package tcp

import (
	"math/bits"

	"github.com/apernet/OpenGFW/analyzer"
)

var _ analyzer.TCPAnalyzer = (*FETAnalyzer)(nil)

// FETAnalyzer stands for "Fully Encrypted Traffic" analyzer.
// It implements an algorithm to detect fully encrypted proxy protocols
// such as Shadowsocks, mentioned in the following paper:
// https://gfw.report/publications/usenixsecurity23/data/paper/paper.pdf
type FETAnalyzer struct{}

func (a *FETAnalyzer) Name() string {
	return "fet"
}

func (a *FETAnalyzer) Limit() int {
	// We only really look at the first packet
	return 8192
}

func (a *FETAnalyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	return newFETStream(logger)
}

type fetStream struct {
	logger analyzer.Logger
}

func newFETStream(logger analyzer.Logger) *fetStream {
	return &fetStream{logger: logger}
}

func (s *fetStream) Feed(rev, start, end bool, skip int, data []byte) (u *analyzer.PropUpdate, done bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	ex1, ex2, ex3, ex4 := analyzeBytes(data)
	ex5 := isTLSorHTTP(data)
	exempt := (ex1 <= 3.4 || ex1 >= 4.6) || ex2 || ex3 > 0.5 || ex4 > 20 || ex5
	return &analyzer.PropUpdate{
		Type: analyzer.PropUpdateReplace,
		M: analyzer.PropMap{
			"ex1": ex1,
			"ex2": ex2,
			"ex3": ex3,
			"ex4": ex4,
			"ex5": ex5,
			"yes": !exempt,
		},
	}, true
}

func (s *fetStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}

// analyzeBytes computes ex1–ex4 metrics in a single pass over data.
// ex1: average popcount per byte (Ex1 in the paper).
// ex2: whether the first six bytes are all printable ASCII (Ex2).
// ex3: fraction of printable ASCII bytes (Ex3).
// ex4: length of the longest contiguous run of printable ASCII bytes (Ex4).
func analyzeBytes(data []byte) (ex1 float32, ex2 bool, ex3 float32, ex4 int) {
	if len(data) == 0 {
		return
	}
	if len(data) < 6 {
		// ex2 requires at least six bytes
		ex2 = false
	}
	totalPop := 0
	printableCount := 0
	maxRun := 0
	currentRun := 0
	firstSixPrintable := true
	for i, b := range data {
		totalPop += bits.OnesCount8(b)
		if b >= 0x20 && b <= 0x7e {
			printableCount++
			currentRun++
		} else {
			if currentRun > maxRun {
				maxRun = currentRun
			}
			currentRun = 0
			if i < 6 {
				firstSixPrintable = false
			}
		}
	}
	if currentRun > maxRun {
		maxRun = currentRun
	}
	n := float32(len(data))
	ex1 = float32(totalPop) / n
	ex2 = len(data) >= 6 && firstSixPrintable
	ex3 = float32(printableCount) / n
	ex4 = maxRun
	return
}

// isTLSorHTTP returns true if the given bytes look like TLS or HTTP.
// This is the "Ex5" metric in the paper.
func isTLSorHTTP(bytes []byte) bool {
	if len(bytes) < 3 {
		return false
	}
	// "We observe that the GFW exempts any connection whose first
	// three bytes match the following regular expression:
	// [\x16-\x17]\x03[\x00-\x09]" - from the paper in Section 4.3
	if bytes[0] >= 0x16 && bytes[0] <= 0x17 &&
		bytes[1] == 0x03 && bytes[2] <= 0x09 {
		return true
	}
	// HTTP request
	str := string(bytes[:3])
	return str == "GET" || str == "HEA" || str == "POS" ||
		str == "PUT" || str == "DEL" || str == "CON" ||
		str == "OPT" || str == "TRA" || str == "PAT"
}
