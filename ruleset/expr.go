package ruleset

import (
	"context"
	"fmt"
	"net"
	"os"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/expr-lang/expr/builtin"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/conf"
	"github.com/expr-lang/expr/vm"
	"gopkg.in/yaml.v3"

	"github.com/apernet/OpenGFW/analyzer"
	"github.com/apernet/OpenGFW/modifier"
	"github.com/apernet/OpenGFW/ruleset/builtins"
	"github.com/apernet/OpenGFW/ruleset/builtins/geo"
)

// ExprRule is the external representation of an expression rule.
type ExprRule struct {
	Name     string        `yaml:"name"`
	Action   string        `yaml:"action"`
	Log      bool          `yaml:"log"`
	Modifier ModifierEntry `yaml:"modifier"`
	Expr     string        `yaml:"expr"`
}

type ModifierEntry struct {
	Name string                 `yaml:"name"`
	Args map[string]interface{} `yaml:"args"`
}

func ExprRulesFromYAML(file string) ([]ExprRule, error) {
	bs, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var rules []ExprRule
	err = yaml.Unmarshal(bs, &rules)
	return rules, err
}

// compiledExprRule is the internal, compiled representation of an expression rule.
type compiledExprRule struct {
	Name        string
	Action      *Action // fallthrough if nil
	Log         bool
	ModInstance modifier.Instance
	Program     *vm.Program
}

var _ Ruleset = (*exprRuleset)(nil)

type exprRuleset struct {
	Rules  []compiledExprRule
	Ans    []analyzer.Analyzer
	Logger Logger

	// useXxx record which built-in environment entries are referenced by at
	// least one rule, so Match can skip populating unused ones (each value
	// stored in the interface map costs an allocation).
	useID, useProto, useIP, usePort bool

	vmPool  sync.Pool
	envPool sync.Pool
}

func (r *exprRuleset) Analyzers(info StreamInfo) []analyzer.Analyzer {
	return r.Ans
}

func (r *exprRuleset) Match(info StreamInfo) MatchResult {
	env := r.envPool.Get().(*exprEnv)
	env.fill(info, r.useID, r.useProto, r.useIP, r.usePort)
	vmInst := r.vmPool.Get().(*vm.VM)
	defer func() {
		r.vmPool.Put(vmInst)
		env.reset()
		r.envPool.Put(env)
	}()
	for _, rule := range r.Rules {
		v, err := vmInst.Run(rule.Program, env.m)
		if err != nil {
			// Log the error and continue to the next rule.
			r.Logger.MatchError(info, rule.Name, err)
			continue
		}
		if vBool, ok := v.(bool); ok && vBool {
			if rule.Log {
				r.Logger.Log(info, rule.Name)
			}
			if rule.Action != nil {
				return MatchResult{
					Action:      *rule.Action,
					ModInstance: rule.ModInstance,
					RuleName:    rule.Name,
				}
			}
		}
	}
	// No match
	return MatchResult{
		Action: ActionMaybe,
	}
}

// CompileExprRules compiles a list of expression rules into a ruleset.
// It returns an error if any of the rules are invalid, or if any of the analyzers
// used by the rules are unknown (not provided in the analyzer list).
func CompileExprRules(rules []ExprRule, ans []analyzer.Analyzer, mods []modifier.Modifier, config *BuiltinConfig) (Ruleset, error) {
	var compiledRules []compiledExprRule
	fullAnMap := analyzersToMap(ans)
	fullModMap := modifiersToMap(mods)
	depAnMap := make(map[string]analyzer.Analyzer)
	usedBuiltins := make(map[string]bool)
	funcMap, geoPreload := buildFunctionMap(config)
	// Compile all rules and build a map of analyzers that are used by the rules.
	for _, rule := range rules {
		if rule.Action == "" && !rule.Log {
			return nil, fmt.Errorf("rule %q must have at least one of action or log", rule.Name)
		}
		var action *Action
		if rule.Action != "" {
			a, ok := actionStringToAction(rule.Action)
			if !ok {
				return nil, fmt.Errorf("rule %q has invalid action %q", rule.Name, rule.Action)
			}
			action = &a
		}
		visitor := &idVisitor{Variables: make(map[string]bool), Identifiers: make(map[string]bool)}
		patcher := &idPatcher{FuncMap: funcMap}
		program, err := expr.Compile(rule.Expr,
			func(c *conf.Config) {
				c.Strict = false
				c.Expect = reflect.Bool
				c.Visitors = append(c.Visitors, visitor, patcher)
				for name, f := range funcMap {
					c.Functions[name] = &builtin.Function{
						Name:  name,
						Func:  f.Func,
						Types: f.Types,
					}
				}
			},
		)
		if err != nil {
			return nil, fmt.Errorf("rule %q has invalid expression: %w", rule.Name, err)
		}
		if patcher.Err != nil {
			return nil, fmt.Errorf("rule %q failed to patch expression: %w", rule.Name, patcher.Err)
		}
		for name := range visitor.Identifiers {
			// Skip built-in analyzers & user-defined variables
			if isBuiltInAnalyzer(name) {
				usedBuiltins[name] = true
				continue
			}
			if visitor.Variables[name] {
				continue
			}
			if _, ok := funcMap[name]; !ok {
				if a, ok := fullAnMap[name]; ok {
					// Analyzer, add to dependency map
					depAnMap[name] = a
				}
			}
		}
		cr := compiledExprRule{
			Name:    rule.Name,
			Action:  action,
			Log:     rule.Log,
			Program: program,
		}
		if action != nil && *action == ActionModify {
			mod, ok := fullModMap[rule.Modifier.Name]
			if !ok {
				return nil, fmt.Errorf("rule %q uses unknown modifier %q", rule.Name, rule.Modifier.Name)
			}
			modInst, err := mod.New(rule.Modifier.Args)
			if err != nil {
				return nil, fmt.Errorf("rule %q failed to create modifier instance: %w", rule.Name, err)
			}
			cr.ModInstance = modInst
		}
		compiledRules = append(compiledRules, cr)
	}
	// Convert the analyzer map to a list.
	var depAns []analyzer.Analyzer
	for _, a := range depAnMap {
		depAns = append(depAns, a)
	}
	// Pre-build all geo matchers needed by the ruleset and release the raw
	// databases (方向一). After that, force a GC cycle so the freed protobuf
	// structures are reclaimed before traffic processing starts (方向四).
	if err := geoPreload.run(); err != nil {
		return nil, fmt.Errorf("failed to preload geo databases: %w", err)
	}
	runtime.GC()
	debug.FreeOSMemory()

	rs := &exprRuleset{
		Rules:    compiledRules,
		Ans:      depAns,
		Logger:   config.Logger,
		useID:    usedBuiltins["id"],
		useProto: usedBuiltins["proto"],
		useIP:    usedBuiltins["ip"],
		usePort:  usedBuiltins["port"],
	}
	rs.initPools()
	return rs, nil
}

func (r *exprRuleset) initPools() {
	r.vmPool.New = func() any { return &vm.VM{} }
	r.envPool.New = func() any { return newExprEnv() }
}

// exprEnv is a reusable expression environment. Reusing the maps across
// Match calls avoids allocating a fresh environment for every property
// update, which is one of the hottest paths for long-lived streams.
type exprEnv struct {
	m        map[string]interface{}
	ip       map[string]string
	ipParsed map[string]net.IP
	port     map[string]uint16
	// anKeys tracks analyzer properties placed in m by the previous fill,
	// so reset only needs to delete those instead of clearing the whole map.
	anKeys []string
}

func newExprEnv() *exprEnv {
	m := make(map[string]interface{}, 8)
	ip := make(map[string]string, 2)
	ipParsed := make(map[string]net.IP, 2)
	port := make(map[string]uint16, 2)
	m["ip"] = ip
	m["ipParsed"] = ipParsed
	m["port"] = port
	return &exprEnv{m: m, ip: ip, ipParsed: ipParsed, port: port}
}

func (e *exprEnv) reset() {
	for _, k := range e.anKeys {
		delete(e.m, k)
	}
	e.anKeys = e.anKeys[:0]
}

func (e *exprEnv) fill(info StreamInfo, useID, useProto, useIP, usePort bool) {
	e.reset()
	if useID {
		e.m["id"] = info.ID
	}
	if useProto {
		e.m["proto"] = info.Protocol.String()
	}
	if useIP {
		e.ip["src"] = info.srcIPString()
		e.ip["dst"] = info.dstIPString()
		e.ipParsed["src"] = info.SrcIP
		e.ipParsed["dst"] = info.DstIP
	}
	if usePort {
		e.port["src"] = info.SrcPort
		e.port["dst"] = info.DstPort
	}
	for anName, anProps := range info.Props {
		if len(anProps) != 0 {
			// Ignore analyzers with empty properties
			e.m[anName] = anProps
			e.anKeys = append(e.anKeys, anName)
		}
	}
}

func isBuiltInAnalyzer(name string) bool {
	switch name {
	case "id", "proto", "ip", "port":
		return true
	default:
		return false
	}
}

func actionStringToAction(action string) (Action, bool) {
	switch strings.ToLower(action) {
	case "allow":
		return ActionAllow, true
	case "block":
		return ActionBlock, true
	case "drop":
		return ActionDrop, true
	case "modify":
		return ActionModify, true
	default:
		return ActionMaybe, false
	}
}

// analyzersToMap converts a list of analyzers to a map of name -> analyzer.
// This is for easier lookup when compiling rules.
func analyzersToMap(ans []analyzer.Analyzer) map[string]analyzer.Analyzer {
	anMap := make(map[string]analyzer.Analyzer)
	for _, a := range ans {
		anMap[a.Name()] = a
	}
	return anMap
}

// modifiersToMap converts a list of modifiers to a map of name -> modifier.
// This is for easier lookup when compiling rules.
func modifiersToMap(mods []modifier.Modifier) map[string]modifier.Modifier {
	modMap := make(map[string]modifier.Modifier)
	for _, m := range mods {
		modMap[m.Name()] = m
	}
	return modMap
}

// idVisitor is a visitor that collects all identifiers in an expression.
// This is for determining which analyzers are used by the expression.
type idVisitor struct {
	Variables   map[string]bool
	Identifiers map[string]bool
}

func (v *idVisitor) Visit(node *ast.Node) {
	if varNode, ok := (*node).(*ast.VariableDeclaratorNode); ok {
		v.Variables[varNode.Name] = true
	} else if idNode, ok := (*node).(*ast.IdentifierNode); ok {
		v.Identifiers[idNode.Value] = true
	}
}

// idPatcher patches the AST during expr compilation, replacing certain values with
// their internal representations for better runtime performance.
type idPatcher struct {
	FuncMap map[string]*Function
	Err     error
}

func (p *idPatcher) Visit(node *ast.Node) {
	switch (*node).(type) {
	case *ast.CallNode:
		callNode := (*node).(*ast.CallNode)
		if callNode.Callee == nil {
			// Ignore invalid call nodes
			return
		}
		if f, ok := p.FuncMap[callNode.Callee.String()]; ok {
			if f.PatchFunc != nil {
				if err := f.PatchFunc(&callNode.Arguments); err != nil {
					p.Err = err
					return
				}
			}
		}
	}
}

type Function struct {
	PatchFunc func(args *[]ast.Node) error
	Func      func(params ...any) (any, error)
	Types     []reflect.Type
}

// patchIPArg rewrites the argument at position idx if it is an "ip.src" or
// "ip.dst" member access. The node is replaced with the equivalent
// "ipParsed.src" / "ipParsed.dst" access so that the runtime Func receives
// a net.IP value directly, skipping net.ParseIP on every call.
func patchIPArg(args *[]ast.Node, idx int) error {
	if idx >= len(*args) {
		return nil
	}
	member, ok := (*args)[idx].(*ast.MemberNode)
	if !ok {
		return nil
	}
	ident, ok := member.Node.(*ast.IdentifierNode)
	if !ok || ident.Value != "ip" {
		return nil
	}
	prop, ok := member.Property.(*ast.StringNode)
	if !ok {
		return nil
	}
	if prop.Value != "src" && prop.Value != "dst" {
		return nil
	}
	(*args)[idx] = &ast.MemberNode{
		Node:     &ast.IdentifierNode{Value: "ipParsed"},
		Property: &ast.StringNode{Value: prop.Value},
	}
	return nil
}

// geoPreloader holds the GeoMatcher and the conditions collected during
// compilation, so all needed matchers can be pre-built in one pass after
// all rules have been compiled.
type geoPreloader struct {
	matcher         *geo.GeoMatcher
	geoIPConditions map[string]struct{}
	geoSiteConditions map[string]struct{}
}

func (p *geoPreloader) addGeoIP(cond string) {
	p.geoIPConditions[strings.ToLower(cond)] = struct{}{}
}

func (p *geoPreloader) addGeoSite(cond string) {
	p.geoSiteConditions[strings.ToLower(cond)] = struct{}{}
}

func (p *geoPreloader) run() error {
	if len(p.geoIPConditions) > 0 {
		conds := make([]string, 0, len(p.geoIPConditions))
		for c := range p.geoIPConditions {
			conds = append(conds, c)
		}
		if err := p.matcher.PreloadGeoIP(conds); err != nil {
			return err
		}
	}
	if len(p.geoSiteConditions) > 0 {
		conds := make([]string, 0, len(p.geoSiteConditions))
		for c := range p.geoSiteConditions {
			conds = append(conds, c)
		}
		if err := p.matcher.PreloadGeoSite(conds); err != nil {
			return err
		}
	}
	return nil
}

func buildFunctionMap(config *BuiltinConfig) (map[string]*Function, *geoPreloader) {
	geoMatcher := geo.NewGeoMatcher(config.GeoSiteFilename, config.GeoIpFilename)
	preloader := &geoPreloader{
		matcher:           geoMatcher,
		geoIPConditions:   make(map[string]struct{}),
		geoSiteConditions: make(map[string]struct{}),
	}
	return map[string]*Function{
		"geoip": {
			PatchFunc: func(args *[]ast.Node) error {
				// Collect the condition string for pre-loading.
				if len(*args) >= 2 {
					if s, ok := (*args)[1].(*ast.StringNode); ok {
						preloader.addGeoIP(s.Value)
					}
				}
				return patchIPArg(args, 0)
			},
			Func: func(params ...any) (any, error) {
				switch ip := params[0].(type) {
				case net.IP:
					return geoMatcher.MatchGeoIpNet(ip, params[1].(string)), nil
				case string:
					return geoMatcher.MatchGeoIp(ip, params[1].(string)), nil
				}
				return false, fmt.Errorf("geoip: unsupported IP type %T", params[0])
			},
			Types: []reflect.Type{
				reflect.TypeOf(geoMatcher.MatchGeoIpNet),
				reflect.TypeOf(geoMatcher.MatchGeoIp),
			},
		},
		"geosite": {
			PatchFunc: func(args *[]ast.Node) error {
				// Collect the condition string for pre-loading.
				if len(*args) >= 2 {
					if s, ok := (*args)[1].(*ast.StringNode); ok {
						preloader.addGeoSite(s.Value)
					}
				}
				return nil
			},
			Func: func(params ...any) (any, error) {
				return geoMatcher.MatchGeoSite(params[0].(string), params[1].(string)), nil
			},
			Types: []reflect.Type{reflect.TypeOf(geoMatcher.MatchGeoSite)},
		},
		"cidr": {
			PatchFunc: func(args *[]ast.Node) error {
				cidrStringNode, ok := (*args)[1].(*ast.StringNode)
				if !ok {
					return fmt.Errorf("cidr: invalid argument type")
				}
				cidr, err := builtins.CompileCIDR(cidrStringNode.Value)
				if err != nil {
					return err
				}
				(*args)[1] = &ast.ConstantNode{Value: cidr}
				return patchIPArg(args, 0)
			},
			Func: func(params ...any) (any, error) {
				switch ip := params[0].(type) {
				case net.IP:
					return builtins.MatchCIDRNet(ip, params[1].(*net.IPNet)), nil
				case string:
					return builtins.MatchCIDR(ip, params[1].(*net.IPNet)), nil
				}
				return false, fmt.Errorf("cidr: unsupported IP type %T", params[0])
			},
			Types: []reflect.Type{
				reflect.TypeOf(builtins.MatchCIDRNet),
				reflect.TypeOf(builtins.MatchCIDR),
			},
		},
		// Override the built-in string() conversion. The built-in is
		// implemented with fmt.Sprintf, which allocates on every call, while
		// OpenGFW rules routinely use string() on string properties (e.g.
		// string(tls.sni)). Keep fmt as a fallback for non-string values.
		"string": {
			Func: func(params ...any) (any, error) {
				if s, ok := params[0].(string); ok {
					return s, nil
				}
				return fmt.Sprintf("%v", params[0]), nil
			},
			Types: []reflect.Type{reflect.TypeOf(func(any) string { return "" })},
		},
		"hostlist": {
			PatchFunc: func(args *[]ast.Node) error {
				if len(*args) < 2 {
					return fmt.Errorf("hostlist: requires 2 arguments (file, host)")
				}
				pathNode, ok := (*args)[0].(*ast.StringNode)
				if !ok {
					return fmt.Errorf("hostlist: first argument must be a string literal path")
				}
				hl, err := builtins.LoadHostList(pathNode.Value)
				if err != nil {
					return fmt.Errorf("hostlist: %w", err)
				}
				(*args)[0] = &ast.ConstantNode{Value: hl}
				return nil
			},
			Func: func(params ...any) (any, error) {
				hl, ok := params[0].(*builtins.HostList)
				if !ok {
					return false, fmt.Errorf("hostlist: invalid list argument")
				}
				switch h := params[1].(type) {
				case string:
					return hl.Match(h), nil
				case nil:
					return false, nil
				default:
					return hl.Match(fmt.Sprintf("%v", h)), nil
				}
			},
			Types: []reflect.Type{
				reflect.TypeOf((func(*builtins.HostList, string) bool)(nil)),
			},
		},
		"lookup": {
			PatchFunc: func(args *[]ast.Node) error {
				var serverStr *ast.StringNode
				if len(*args) > 1 {
					// Has the optional server argument
					var ok bool
					serverStr, ok = (*args)[1].(*ast.StringNode)
					if !ok {
						return fmt.Errorf("lookup: invalid argument type")
					}
				}
				r := &net.Resolver{
					Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
						if serverStr != nil {
							address = serverStr.Value
						}
						return config.ProtectedDialContext(ctx, network, address)
					},
				}
				if len(*args) > 1 {
					(*args)[1] = &ast.ConstantNode{Value: r}
				} else {
					*args = append(*args, &ast.ConstantNode{Value: r})
				}
				return nil
			},
			Func: func(params ...any) (any, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				defer cancel()
				return params[1].(*net.Resolver).LookupHost(ctx, params[0].(string))
			},
			Types: []reflect.Type{
				reflect.TypeOf((func(string, *net.Resolver) []string)(nil)),
			},
		},
	}, preloader
}
