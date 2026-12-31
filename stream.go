package zz

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"os"
	"sync"

	"github.com/townsendmerino/zz/internal/delta"
	"github.com/townsendmerino/zz/internal/exe"
)

func writeFull(w io.Writer, b []byte) error {
	if len(b) == 0 {
		return nil
	}
	n, err := w.Write(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}

// Writer implements [io.WriteCloser], compressing writes into concurrent framed blocks.
// Streams produced by Writer interoperate with both [NewReader] and [Decompress].
type Writer struct {
	dst         io.Writer
	cfg         config
	bSize       int
	batchTarget int
	buf         []byte
	outBuf      []byte
	crc         hash.Hash32
	wroteHeader bool
	closed      bool
	err         error
}

// NewWriter returns a streaming compressor writing to dst.
// Callers must call [Writer.Close] to flush buffered data and write the stream CRC-32C trailer.
func NewWriter(dst io.Writer, opts ...Option) (*Writer, error) {
	cfg := applyOptions(opts)
	bSize := cfg.effectiveBlockSize()
	batchBlocks := max(1, min(cfg.workers, 8))
	return &Writer{
		dst:         dst,
		cfg:         cfg,
		bSize:       bSize,
		batchTarget: bSize * batchBlocks,
		crc:         crc32.New(crcTable),
	}, nil
}

// Reset discards unflushed state and prepares w to write a new compressed stream to dst.
func (w *Writer) Reset(dst io.Writer) {
	w.dst = dst
	w.buf = w.buf[:0]
	w.outBuf = w.outBuf[:0]
	w.crc.Reset()
	w.wroteHeader = false
	w.closed = false
	w.err = nil
}

func (w *Writer) writeHeaderIfNeeded() error {
	if w.wroteHeader {
		return nil
	}
	var hdr [len(frameMagic) + 1]byte
	copy(hdr[:], frameMagic)
	hdr[len(frameMagic)] = 0
	if err := writeFull(w.dst, hdr[:]); err != nil {
		w.err = err
		return err
	}
	w.wroteHeader = true
	return nil
}

func serializeFrameBlockHeader(dst []byte, eb *encodedFrameBlock) []byte {
	dst = appendUvar64(dst, uint64(eb.rawLen))
	flags := eb.codec & 0x07
	if len(eb.exeSpans) > 0 {
		flags |= flagExeSpans
	}
	if !eb.deltaSpec.IsZero() {
		flags |= flagDelta
	}
	if len(eb.dictBytes) > 0 {
		flags |= flagWordDict
	}
	if eb.lzpLen > 0 {
		flags |= flagLZP
	}
	dst = append(dst, flags)
	if eb.codec != codecStored {
		dst = appendUvar64(dst, uint64(len(eb.payload)))
	}
	var crcBuf [4]byte
	binary.LittleEndian.PutUint32(crcBuf[:], eb.crc32)
	dst = append(dst, crcBuf[:]...)

	if len(eb.exeSpans) > 0 {
		dst = appendUvar64(dst, uint64(len(eb.exeSpans)))
		for _, sp := range eb.exeSpans {
			dst = append(dst, sp.Arch)
			dst = appendUvar64(dst, uint64(sp.Offset))
			dst = appendUvar64(dst, uint64(sp.Size))
		}
	}
	if !eb.deltaSpec.IsZero() {
		dst = eb.deltaSpec.AppendWire(dst)
	}
	if len(eb.dictBytes) > 0 {
		dst = appendUvar64(dst, uint64(len(eb.dictBytes)))
		dst = append(dst, eb.dictBytes...)
		dst = appendUvar64(dst, uint64(eb.midLen))
	}
	if eb.lzpLen > 0 {
		dst = appendUvar64(dst, uint64(eb.lzpLen))
	}
	return dst
}

func (w *Writer) writeEncodedBlock(eb *encodedFrameBlock) error {
	w.outBuf = serializeFrameBlockHeader(w.outBuf[:0], eb)
	if err := writeFull(w.dst, w.outBuf); err != nil {
		w.err = err
		return err
	}
	if err := writeFull(w.dst, eb.payload); err != nil {
		w.err = err
		return err
	}
	return nil
}

func (w *Writer) encodeAndWriteChunk(chunk []byte) error {
	if len(chunk) == 0 {
		return nil
	}
	if err := w.cfg.ctxErr(); err != nil {
		w.err = err
		return err
	}
	if err := w.writeHeaderIfNeeded(); err != nil {
		return err
	}
	_, _ = w.crc.Write(chunk)

	toProcess := len(chunk)
	nBlocks := (toProcess + w.bSize - 1) / w.bSize
	if nBlocks == 1 {
		ws := acquireLaneWS()
		ws.fastEffort = w.cfg.fastEffort
		ws.staticANS = w.cfg.staticANS
		eb := encodeStandaloneBlock(chunk, w.cfg.level, ws, true)
		err := w.writeEncodedBlock(&eb)
		releaseLaneWS(ws)
		return err
	}

	blocks := make([]encodedFrameBlock, nBlocks)
	jobCh := make(chan int, nBlocks)
	for i := range nBlocks {
		jobCh <- i
	}
	close(jobCh)

	var ctxErr error
	var errOnce sync.Once
	nW := min(w.cfg.workers, nBlocks)
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			ws := acquireLaneWS()
			ws.fastEffort = w.cfg.fastEffort
			ws.staticANS = w.cfg.staticANS
			defer releaseLaneWS(ws)
			for idx := range jobCh {
				if err := w.cfg.ctxErr(); err != nil {
					errOnce.Do(func() { ctxErr = err })
					return
				}
				s := idx * w.bSize
				e := min(toProcess, s+w.bSize)
				blocks[idx] = encodeStandaloneBlock(chunk[s:e], w.cfg.level, ws, false)
			}
		}()
	}
	wg.Wait()
	if ctxErr != nil {
		w.err = ctxErr
		return ctxErr
	}

	for i := range blocks {
		err := w.writeEncodedBlock(&blocks[i])
		blocks[i] = encodedFrameBlock{}
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *Writer) flushBatch(flushAll bool) error {
	if w.err != nil {
		return w.err
	}
	if err := w.cfg.ctxErr(); err != nil {
		w.err = err
		return err
	}
	if err := w.writeHeaderIfNeeded(); err != nil {
		return err
	}

	var toProcess int
	if flushAll {
		toProcess = len(w.buf)
	} else {
		fullBlocks := len(w.buf) / w.bSize
		toProcess = fullBlocks * w.bSize
	}
	if toProcess == 0 {
		return nil
	}
	if err := w.encodeAndWriteChunk(w.buf[:toProcess]); err != nil {
		return err
	}

	rem := len(w.buf) - toProcess
	if rem > 0 {
		copy(w.buf[:rem], w.buf[toProcess:])
	}
	w.buf = w.buf[:rem]
	return nil
}

// Write compresses p into the underlying stream.
func (w *Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if w.err != nil {
		return 0, w.err
	}
	if err := w.cfg.ctxErr(); err != nil {
		w.err = err
		return 0, err
	}
	written := 0
	for len(p) > 0 {
		if len(w.buf) == 0 && len(p) >= w.batchTarget {
			if err := w.encodeAndWriteChunk(p[:w.batchTarget]); err != nil {
				return written, err
			}
			p = p[w.batchTarget:]
			written += w.batchTarget
			continue
		}
		if w.buf == nil {
			w.buf = make([]byte, 0, min(w.batchTarget, max(w.bSize*2, len(p))))
		}
		space := w.batchTarget - len(w.buf)
		take := min(len(p), space)
		w.buf = append(w.buf, p[:take]...)
		p = p[take:]
		written += take
		if len(w.buf) >= w.batchTarget {
			if err := w.flushBatch(false); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

// CompressTo compresses src in zero-copy parallel blocks and streams the framed output
// directly to dst in bounded O(workers) control memory without batch-barrier stalls.
// Output is bit-identical to [Compress] (and to [NewWriter] without intermediate [Writer.Flush] calls).
func CompressTo(dst io.Writer, src []byte, opts ...Option) error {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	bSize := cfg.effectiveBlockSize()

	if len(src) == 0 {
		var emptyFrame [len(frameMagic) + 1 + 5]byte
		copy(emptyFrame[:], frameMagic)
		emptyFrame[len(frameMagic)] = 0
		emptyFrame[len(frameMagic)+1] = 0
		binary.LittleEndian.PutUint32(emptyFrame[len(frameMagic)+2:], checksum32(nil))
		return writeFull(dst, emptyFrame[:])
	}

	var hdrBuf [256]byte
	if len(src) <= bSize {
		ws := acquireLaneWS()
		ws.fastEffort = cfg.fastEffort
		ws.staticANS = cfg.staticANS
		eb := encodeStandaloneBlock(src, cfg.level, ws, true)
		hb := append(hdrBuf[:0], frameMagic...)
		hb = append(hb, 0)
		hb = serializeFrameBlockHeader(hb, &eb)
		wErr := writeFull(dst, hb)
		if wErr == nil {
			wErr = writeFull(dst, eb.payload)
		}
		releaseLaneWS(ws)
		if wErr != nil {
			return wErr
		}
		var tr [5]byte
		tr[0] = 0
		binary.LittleEndian.PutUint32(tr[1:5], eb.crc32)
		return writeFull(dst, tr[:])
	}

	var hdr [len(frameMagic) + 1]byte
	copy(hdr[:], frameMagic)
	hdr[len(frameMagic)] = 0
	if err := writeFull(dst, hdr[:]); err != nil {
		return err
	}

	writeEB := func(w io.Writer, eb *encodedFrameBlock) error {
		hb := serializeFrameBlockHeader(hdrBuf[:0], eb)
		if err := writeFull(w, hb); err != nil {
			return err
		}
		return writeFull(w, eb.payload)
	}

	nBlocks := (len(src) + bSize - 1) / bSize
	nW := min(cfg.workers, nBlocks)
	maxInFlight := min(nBlocks, max(nW*2, 8))
	ring := maxInFlight + nW

	type doneMsg struct {
		idx int
		eb  encodedFrameBlock
		err error
	}
	sem := make(chan struct{}, maxInFlight)
	abortCh := make(chan struct{})
	var abortOnce sync.Once
	signalAbort := func() { abortOnce.Do(func() { close(abortCh) }) }
	doneCh := make(chan doneMsg, ring)

	var dispWG sync.WaitGroup
	dispWG.Add(1)
	jobCh := make(chan int, nW)
	go func() {
		defer dispWG.Done()
		defer close(jobCh)
		for i := range nBlocks {
			if cfg.ctxErr() != nil {
				signalAbort()
				return
			}
			select {
			case sem <- struct{}{}:
			case <-abortCh:
				return
			}
			jobCh <- i
		}
	}()

	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			ws := acquireLaneWS()
			ws.fastEffort = cfg.fastEffort
			ws.staticANS = cfg.staticANS
			defer releaseLaneWS(ws)
			for idx := range jobCh {
				if err := cfg.ctxErr(); err != nil {
					doneCh <- doneMsg{idx: idx, err: err}
					<-sem
					continue
				}
				select {
				case <-abortCh:
					<-sem
					continue
				default:
				}
				s := idx * bSize
				e := min(len(src), s+bSize)
				eb := encodeStandaloneBlock(src[s:e], cfg.level, ws, false)
				doneCh <- doneMsg{idx: idx, eb: eb}
			}
		}()
	}
	go func() {
		dispWG.Wait()
		wg.Wait()
		close(doneCh)
	}()

	bw := bufio.NewWriterSize(dst, 64<<10)
	ready := make([]encodedFrameBlock, ring)
	have := make([]bool, ring)
	streamCRC := crc32.New(crcTable)
	nextIdx := 0
	var firstErr error

	for msg := range doneCh {
		if msg.err != nil {
			if firstErr == nil {
				firstErr = msg.err
				signalAbort()
			}
			continue
		}
		if firstErr != nil {
			<-sem
			continue
		}
		slot := msg.idx % ring
		ready[slot] = msg.eb
		have[slot] = true
		for nextIdx < nBlocks {
			rSlot := nextIdx % ring
			if !have[rSlot] {
				break
			}
			if firstErr == nil {
				s := nextIdx * bSize
				e := min(len(src), s+bSize)
				_, _ = streamCRC.Write(src[s:e])
				if err := writeEB(bw, &ready[rSlot]); err != nil {
					firstErr = err
					signalAbort()
				}
			}
			ready[rSlot] = encodedFrameBlock{}
			have[rSlot] = false
			nextIdx++
			<-sem
		}
	}
	if firstErr != nil {
		return firstErr
	}
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	var tr [5]byte
	tr[0] = 0
	binary.LittleEndian.PutUint32(tr[1:5], streamCRC.Sum32())
	if err := writeFull(bw, tr[:]); err != nil {
		return err
	}
	return bw.Flush()
}

// Flush compresses and writes all currently buffered data as a frame block.
func (w *Writer) Flush() error {
	if w.closed {
		return io.ErrClosedPipe
	}
	return w.flushBatch(true)
}

// Close flushes remaining buffered data and writes the EOF marker and 32-bit stream CRC-32C.
func (w *Writer) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	if err := w.flushBatch(true); err != nil {
		return err
	}
	var trailer [5]byte
	trailer[0] = 0
	binary.LittleEndian.PutUint32(trailer[1:5], w.crc.Sum32())
	if err := writeFull(w.dst, trailer[:]); err != nil {
		w.err = err
		return err
	}
	return nil
}

type byteReadReader interface {
	io.Reader
	io.ByteReader
}

// Reader implements [io.Reader], incrementally decompressing framed zz streams in bounded
// O(blockSize) memory. By default, Reader seamlessly continues across concatenated frames;
// call [Reader.Multistream] with false to stop after a single frame without reading past its trailer.
type Reader struct {
	src         byteReadReader
	ownedBR     *bufio.Reader
	cfg         config
	crc         hash.Hash32
	ws          *laneWorkspace
	compBuf     []byte
	blockBuf    []byte
	blockPos    int
	readHeader  bool
	multistream bool
	closed      bool
	eof         bool
	err         error
}

// NewReader returns a streaming decompressor reading from src.
func NewReader(src io.Reader, opts ...Option) (*Reader, error) {
	cfg := applyOptions(opts)
	r := &Reader{
		cfg: cfg,
		crc: crc32.New(crcTable),
	}
	if err := r.Reset(src); err != nil {
		return nil, err
	}
	return r, nil
}

// Reset prepares r to read a new compressed stream from src, reusing internal buffers
// and re-enabling multistream mode without mutating any caller-supplied [*bufio.Reader].
func (r *Reader) Reset(src io.Reader) error {
	if brr, ok := src.(byteReadReader); ok {
		if r.ownedBR != nil {
			r.ownedBR.Reset(nil)
		}
		r.src = brr
	} else {
		if r.ownedBR == nil {
			r.ownedBR = bufio.NewReaderSize(src, 64*1024)
		} else {
			r.ownedBR.Reset(src)
		}
		r.src = r.ownedBR
	}
	r.crc.Reset()
	r.blockBuf = r.blockBuf[:0]
	r.blockPos = 0
	r.readHeader = false
	r.multistream = true
	r.closed = false
	r.eof = false
	r.err = nil
	return nil
}

func (r *Reader) readPayloadBounded(n int) ([]byte, error) {
	if cap(r.compBuf) >= n {
		buf := r.compBuf[:n]
		_, err := io.ReadFull(r.src, buf)
		return buf, err
	}
	if n <= 64<<10 {
		r.compBuf = make([]byte, n)
		_, err := io.ReadFull(r.src, r.compBuf)
		return r.compBuf, err
	}
	out := r.compBuf[:0]
	if cap(out) < 64<<10 {
		out = make([]byte, 0, 64<<10)
	} else {
		take := min(n, cap(out))
		out = out[:take]
		got, err := io.ReadFull(r.src, out)
		if err != nil {
			r.compBuf = out[:got]
			return nil, err
		}
	}
	var chunk [64 << 10]byte
	rem := n - len(out)
	for rem > 0 {
		take := min(rem, len(chunk))
		got, err := io.ReadFull(r.src, chunk[:take])
		out = append(out, chunk[:got]...)
		if err != nil {
			r.compBuf = out
			return nil, err
		}
		rem -= got
	}
	r.compBuf = out
	return out, nil
}

// Multistream controls whether Reader automatically continues across concatenated zz frames.
// When false, Reader stops immediately after a single frame's 5-byte trailer without reading
// any trailing bytes when src implements [io.ByteReader] (such as [*bufio.Reader] or [*bytes.Reader]).
func (r *Reader) Multistream(ok bool) {
	r.multistream = ok
}

func mapStreamReadErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func readStreamUvarint(r io.ByteReader) (uint64, error) {
	var x uint64
	var s uint
	for i := range 10 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, mapStreamReadErr(err)
		}
		if b < 0x80 {
			if i == 9 && b > 1 {
				return 0, ErrCorrupt
			}
			return x | uint64(b)<<s, nil
		}
		x |= uint64(b&0x7f) << s
		s += 7
	}
	return 0, ErrCorrupt
}

func readSliceBounded(r io.Reader, n int) ([]byte, error) {
	return readSliceBoundedInto(nil, r, n)
}

func readSliceBoundedInto(dst []byte, r io.Reader, n int) ([]byte, error) {
	if n <= 0 {
		return dst[:0], nil
	}
	if cap(dst) >= n {
		buf := dst[:n]
		_, err := io.ReadFull(r, buf)
		return buf, err
	}
	if n <= 64<<10 {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		return buf, err
	}
	// When backed by an in-memory *bytes.Reader or regular *os.File whose remaining byte length
	// physically satisfies n, a single exact allocation + ReadFull is immune to header bombs and
	// eliminates geometric append reallocations and 64 KiB bounce copies.
	if br, ok := r.(*bytes.Reader); ok {
		if br.Len() >= n {
			buf := make([]byte, n)
			_, err := io.ReadFull(br, buf)
			return buf, err
		}
	} else if f, ok := r.(*os.File); ok {
		if cur, sErr := f.Seek(0, io.SeekCurrent); sErr == nil && cur >= 0 {
			if fi, stErr := f.Stat(); stErr == nil && fi.Mode().IsRegular() && fi.Size()-cur >= int64(n) {
				buf := make([]byte, n)
				_, err := io.ReadFull(f, buf)
				return buf, err
			}
		}
	}

	out := dst[:0]
	if cap(out) < 64<<10 {
		out = make([]byte, 0, 64<<10)
	}
	var chunk [64 << 10]byte
	rem := n
	for rem > 0 {
		take := min(rem, len(chunk))
		got, err := io.ReadFull(r, chunk[:take])
		out = append(out, chunk[:got]...)
		if err != nil {
			return nil, err
		}
		rem -= got
	}
	return out, nil
}

func (r *Reader) readFrameHeader(allowCleanEOF bool) error {
	b0, err := r.src.ReadByte()
	if err != nil {
		if allowCleanEOF && errors.Is(err, io.EOF) {
			r.eof = true
			return io.EOF
		}
		return mapStreamReadErr(err)
	}
	if b0 != frameMagic[0] {
		return ErrCorrupt
	}
	var hdr [len(frameMagic)]byte
	hdr[0] = b0
	if _, err := io.ReadFull(r.src, hdr[1:]); err != nil {
		return mapStreamReadErr(err)
	}
	if string(hdr[:]) != frameMagic {
		return ErrCorrupt
	}
	fFlags, err := readStreamUvarint(r.src)
	if err != nil {
		return err
	}
	if (fFlags &^ knownFrameFlags) != 0 {
		return ErrCorrupt
	}
	r.readHeader = true
	return nil
}

func (r *Reader) decodeNextBlock() error {
	for {
		if err := r.cfg.ctxErr(); err != nil {
			return err
		}
		if !r.readHeader {
			if err := r.readFrameHeader(false); err != nil {
				return err
			}
		}

		rawLenU, err := readStreamUvarint(r.src)
		if err != nil {
			return err
		}
		if rawLenU == 0 {
			var tr [4]byte
			if _, err := io.ReadFull(r.src, tr[:]); err != nil {
				return mapStreamReadErr(err)
			}
			wantCRC := binary.LittleEndian.Uint32(tr[:])
			if r.crc.Sum32() != wantCRC {
				return ErrChecksum
			}
			if !r.multistream {
				r.eof = true
				return io.EOF
			}
			r.crc.Reset()
			r.readHeader = false
			if err := r.readFrameHeader(true); err != nil {
				return err
			}
			continue
		}

		if rawLenU > maxBlockSize {
			return ErrCorrupt
		}
		if rawLenU > uint64(r.cfg.maxMemory) {
			return ErrLimitExceeded
		}

		var pb parsedFrameBlock
		pb.rawLen = uint32(rawLenU)

		flags, err := r.src.ReadByte()
		if err != nil {
			return mapStreamReadErr(err)
		}
		if (flags & 0x80) != 0 {
			return ErrCorrupt
		}
		pb.codec = flags & 0x07
		if pb.codec > codecStaticANS {
			return ErrCorrupt
		}
		if pb.codec == codecStored && flags != codecStored {
			return ErrCorrupt
		}
		if (flags&flagWordDict) != 0 && pb.codec != codecTextBWT && pb.codec != codecQuick {
			return ErrCorrupt
		}
		if (flags&(flagExeSpans|flagDelta)) != 0 && (pb.codec == codecTextBWT || (flags&flagWordDict) != 0) {
			return ErrCorrupt
		}
		if (flags&flagExeSpans) != 0 && (flags&flagDelta) != 0 {
			return ErrCorrupt
		}

		compLenU := rawLenU
		if pb.codec != codecStored {
			compLenU, err = readStreamUvarint(r.src)
			if err != nil {
				return err
			}
			if compLenU == 0 || compLenU >= rawLenU {
				return ErrCorrupt
			}
		}
		var crcBuf [4]byte
		if _, err := io.ReadFull(r.src, crcBuf[:]); err != nil {
			return mapStreamReadErr(err)
		}
		pb.crc32 = binary.LittleEndian.Uint32(crcBuf[:])

		if (flags & flagExeSpans) != 0 {
			ns, err := readStreamUvarint(r.src)
			if err != nil {
				return err
			}
			if ns == 0 || ns > exe.MaxSpans {
				return ErrCorrupt
			}
			pb.exeSpans = make([]exe.CodeSpan, int(ns))
			for k := range pb.exeSpans {
				arch, errA := r.src.ReadByte()
				if errA != nil {
					return mapStreamReadErr(errA)
				}
				off, errO := readStreamUvarint(r.src)
				if errO != nil {
					return errO
				}
				sz, errS := readStreamUvarint(r.src)
				if errS != nil {
					return errS
				}
				if off > rawLenU || sz > rawLenU-off {
					return ErrCorrupt
				}
				pb.exeSpans[k] = exe.CodeSpan{Offset: uint32(off), Size: uint32(sz), Arch: arch}
			}
			if !exe.ValidateSpans(pb.exeSpans, rawLenU) {
				return ErrCorrupt
			}
		}
		if (flags & flagDelta) != 0 {
			ds, validD, err := delta.ReadWire(r.src)
			if err != nil {
				return mapStreamReadErr(err)
			}
			if !validD {
				return ErrCorrupt
			}
			pb.deltaSpec = ds
		}
		if (flags & flagWordDict) != 0 {
			dLen, err := readStreamUvarint(r.src)
			if err != nil {
				return err
			}
			if dLen == 0 || dLen >= rawLenU || dLen > 1<<20 {
				return ErrCorrupt
			}
			pb.dictBytes, err = readSliceBounded(r.src, int(dLen))
			if err != nil {
				return mapStreamReadErr(err)
			}
			mLen, err := readStreamUvarint(r.src)
			if err != nil {
				return err
			}
			if mLen == 0 || mLen >= rawLenU {
				return ErrCorrupt
			}
			pb.midLen = uint32(mLen)
		}
		if (flags & flagLZP) != 0 {
			if pb.codec != codecTextBWT {
				return ErrCorrupt
			}
			upper := rawLenU
			if (flags & flagWordDict) != 0 {
				upper = uint64(pb.midLen)
			}
			lLen, err := readStreamUvarint(r.src)
			if err != nil {
				return err
			}
			if lLen == 0 || lLen >= upper || lLen >= (1<<24) {
				return ErrCorrupt
			}
			pb.lzpLen = uint32(lLen)
		}

		if !validateParsedBlockBounds(&pb) {
			return ErrCorrupt
		}
		pb.payload, err = r.readPayloadBounded(int(compLenU))
		if err != nil {
			return mapStreamReadErr(err)
		}

		if r.ws == nil {
			r.ws = acquireLaneWS()
		}
		dec, err := decodeStandaloneBlock(&pb, r.blockBuf[:0], r.ws)
		if err != nil {
			return err
		}
		r.blockBuf = dec
		r.blockPos = 0
		_, _ = r.crc.Write(dec)
		return nil
	}
}

// Read decompresses up to len(p) bytes from the stream.
func (r *Reader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	for r.blockPos >= len(r.blockBuf) {
		if err := r.decodeNextBlock(); err != nil {
			if err == io.EOF {
				r.releaseWS()
				return 0, io.EOF
			}
			r.err = err
			r.releaseWS()
			return 0, err
		}
	}

	n := copy(p, r.blockBuf[r.blockPos:])
	r.blockPos += n
	return n, nil
}

func (r *Reader) releaseWS() {
	if r.ws != nil {
		releaseLaneWS(r.ws)
		r.ws = nil
	}
	if cap(r.compBuf) > maxPoolRetain {
		r.compBuf = nil
	}
	if cap(r.blockBuf) > maxPoolRetain {
		r.blockBuf = nil
	}
}

// Close releases pooled workspaces and oversized scratch buffers held by Reader.
// Subsequent Read calls return [io.ErrClosedPipe] until [Reader.Reset] is called.
func (r *Reader) Close() error {
	r.closed = true
	r.releaseWS()
	return nil
}
