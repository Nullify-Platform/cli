package localtools

import "time"

const (
	// maxOutputBytes is the budget for every result sent to the model. The server cuts results at 30,000 bytes, so
	// the notes that the client adds at the end survive.
	maxOutputBytes = 28 << 10
	// outputNoteReserve keeps room at the end of a result for a continuation note.
	outputNoteReserve = 512

	maxInputBytes = 1 << 20
	maxCallIDLen  = 128

	readDefaultLines = 2000
	readMaxLineRunes = 2000
	readWholeFileMax = 256 << 10
	// readRangeFileMax is the largest file that a read of a range can use. A read goes through the whole file to
	// count its lines and to hash it.
	readRangeFileMax = 64 << 20
	// readBufferBytes is the read buffer of a file read. It holds at least the bytes that are checked for binary data.
	readBufferBytes = 64 << 10
	// readKeepLineBytes is the most bytes of one line that a read keeps. It holds readMaxLineRunes runes of any size
	// and a CRLF line ending.
	readKeepLineBytes = readMaxLineRunes*4 + 2
	// blockScanLineBytes is the most bytes of a line before the requested range that a read keeps, to find the start
	// of a private key that runs into the range.
	blockScanLineBytes = 512
	sniffBytes         = 8 << 10

	maxChangeFileBytes = 10 << 20
	maxWriteContent    = 12 << 10
	maxEditStrings     = 12 << 10
	// maxShellCommand and maxShellLines are the most bytes and lines a command can have, so the approval panel
	// always shows all of it.
	maxShellCommand = 2000
	maxShellLines   = 20
	maxDescription  = 200
	maxPathBytes    = 4096
	maxPatternBytes = 2048

	globMaxPaths = 100

	grepDefaultHead  = 250
	grepMaxHead      = 1000
	grepMaxFileBytes = 5 << 20
	grepMaxContext   = 20
	grepMaxSkipNames = 20
	// ignoreFileMaxBytes is the largest .gitignore file that glob and grep use.
	ignoreFileMaxBytes = 1 << 20
	searchTimeLimit    = 30 * time.Second

	shellDefaultTimeout = 120 * time.Second
	shellMinTimeout     = time.Second
	shellMaxTimeout     = 600 * time.Second
	shellHeadBytes      = 13 << 10
	shellTailBytes      = 13 << 10
	shellProgressEvery  = 200 * time.Millisecond
	shellKillDelay      = 2 * time.Second

	// minTimeLeft is the least time before the server stops waiting that a tool needs to start.
	minTimeLeft = 5 * time.Second
	// approvalMargin closes an approval panel this long before the server stops waiting.
	approvalMargin = 5 * time.Second

	diffContextLines = 3
	diffMaxLines     = 2000
	labelMaxRunes    = 80
)
