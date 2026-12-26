package zz

import (
	"bufio"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"sync"

	"github.com/townsendmerino/zz/internal/delta"
	"github.com/townsendmerino/zz/internal/exe"
)

// Writer implements [io.WriteCloser], compressing writes into concurrent framed blocks.
// Streams written by Writer are 100% compatible with both [NewReader] and [Decompress].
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

// NewWriter creates a streaming compressor writing to dst.
// Callers must call [Writer.Close] to flush any buffered data and write the stream checksum trailer.
func NewWriter(dst io.Writer, opts ...Option) (*Writer, error) {
	cfg := applyOptions(opts)
	bSize := cfg.effectiveBlockSize()
	batchBlocks := max(1, min(cfg.workers, 8))
	return &Writer{
		dst:         dst,
		cfg:         cfg,
		bSize:       bSize,
		batchTarget: bSize * batchBlocks,
		buf:         make([]byte, 0, bSize*min(batchBlocks, 2)),
		crc:         crc32.New(crcTable),
	}, nil
}

// Reset discards any unflushed state and prepares w to write a new compressed stream to dst.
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
	if _, err := io.WriteString(w.dst, frameMagic); err != nil {
		w.err = err
		return err
	}
	w.wroteHeader = true
	return nil
}

func (w *Writer) flushBatch(flushAll bool) error {
	if w.err != nil {
		return w.err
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

	chunk := w.buf[:toProcess]
	_, _ = w.crc.Write(chunk)

	nBlocks := (toProcess + w.bSize - 1) / w.bSize
	if nBlocks == 1 {
		ws := acquireLaneWS()
		eb := encodeStandaloneBlock(chunk, w.cfg.level, ws, true)
		w.outBuf = serializeFrameBlock(w.outBuf[:0], &eb)
		releaseLaneWS(ws)
	} else {
		blocks := make([]encodedFrameBlock, nBlocks)
		jobCh := make(chan int, nBlocks)
		for i := range nBlocks {
			jobCh <- i
		}
		close(jobCh)

		nW := min(w.cfg.workers, nBlocks)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				ws := acquireLaneWS()
				defer releaseLaneWS(ws)
				for idx := range jobCh {
					s := idx * w.bSize
					e := min(toProcess, s+w.bSize)
					blocks[idx] = encodeStandaloneBlock(chunk[s:e], w.cfg.level, ws, false)
				}
			}()
		}
		wg.Wait()

		w.outBuf = w.outBuf[:0]
		for i := range blocks {
			w.outBuf = serializeFrameBlock(w.outBuf, &blocks[i])
		}
	}

	if _, err := w.dst.Write(w.outBuf); err != nil {
		w.err = err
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
	written := 0
	for len(p) > 0 {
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

// Flush compresses and writes all currently buffered data as a frame block to the underlying writer.
func (w *Writer) Flush() error {
	if w.closed {
		return io.ErrClosedPipe
	}
	return w.flushBatch(true)
}

// Close flushes any remaining buffered data and writes the EOF marker and 32-bit stream checksum.
func (w *Writer) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	if err := w.flushBatch(true); err != nil {
		return err
	}
	var trailer [5]byte
	trailer[0] = 0 // EOF block rawLen == 0
	binary.LittleEndian.PutUint32(trailer[1:5], w.crc.Sum32())
	if _, err := w.dst.Write(trailer[:]); err != nil {
		w.err = err
		return err
	}
	return nil
}

type byteReadReader interface {
	io.Reader
	io.ByteReader
}

// Reader implements [io.Reader], incrementally decompressing a framed zz stream in bounded O(blockSize) memory.
// If the underlying io.Reader implements [io.ByteReader] (such as [*bufio.Reader], [*bytes.Reader], or [*bytes.Buffer]),
// Reader reads exact frame bytes without buffering past the end of the zz frame. Otherwise, Reader wraps src in an
// internal [*bufio.Reader] and may read ahead beyond the frame trailer.
type Reader struct {
	src        byteReadReader
	ownedBR    *bufio.Reader
	cfg        config
	crc        hash.Hash32
	ws         *laneWorkspace
	blockBuf   []byte
	blockPos   int
	readHeader bool
	eof        bool
	err        error
}

// NewReader creates a streaming decompressor reading from src.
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
// without mutating any caller-supplied [*bufio.Reader] (fixes H6).
func (r *Reader) Reset(src io.Reader) error {
	if brr, ok := src.(byteReadReader); ok {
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
	r.eof = false
	r.err = nil
	return nil
}

// mapStreamReadErr preserves underlying I/O errors and maps mid-frame EOF to io.ErrUnexpectedEOF (fixes H6).
func mapStreamReadErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return io.ErrUnexpectedEOF
	}
	// binary.ReadUvarint returns an overflow error on >10 continuation bytes
	if err.Error() == "binary: varint overflows a 64-bit integer" {
		return ErrCorrupt
	}
	return err
}

func (r *Reader) decodeNextBlock() error {
	if !r.readHeader {
		var hdr [len(frameMagic)]byte
		if _, err := io.ReadFull(r.src, hdr[:]); err != nil {
			return mapStreamReadErr(err)
		}
		if string(hdr[:]) != frameMagic {
			return ErrCorrupt
		}
		r.readHeader = true
	}

	rawLenU, err := binary.ReadUvarint(r.src)
	if err != nil {
		return mapStreamReadErr(err)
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
		r.eof = true
		return io.EOF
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
	if pb.codec > codecTextBWT {
		return ErrCorrupt
	}

	compLenU := rawLenU
	if pb.codec != codecStored {
		compLenU, err = binary.ReadUvarint(r.src)
		if err != nil {
			return mapStreamReadErr(err)
		}
		if compLenU > maxBlockSize*2 {
			return ErrCorrupt
		}
	}
	var crcBuf [4]byte
	if _, err := io.ReadFull(r.src, crcBuf[:]); err != nil {
		return mapStreamReadErr(err)
	}
	pb.crc32 = binary.LittleEndian.Uint32(crcBuf[:])

	if (flags & flagExeSpans) != 0 {
		ns, err := binary.ReadUvarint(r.src)
		if err != nil {
			return mapStreamReadErr(err)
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
			off, errO := binary.ReadUvarint(r.src)
			if errO != nil {
				return mapStreamReadErr(errO)
			}
			sz, errS := binary.ReadUvarint(r.src)
			if errS != nil {
				return mapStreamReadErr(errS)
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
		ds, err := r.src.ReadByte()
		if err != nil {
			return mapStreamReadErr(err)
		}
		if !delta.ValidStride(ds) {
			return ErrCorrupt
		}
		pb.deltaStride = ds
	}
	if (flags & flagWordDict) != 0 {
		dLen, err := binary.ReadUvarint(r.src)
		if err != nil {
			return mapStreamReadErr(err)
		}
		if dLen == 0 || dLen > 1<<20 {
			return ErrCorrupt
		}
		pb.dictBytes = make([]byte, int(dLen))
		if _, err := io.ReadFull(r.src, pb.dictBytes); err != nil {
			return mapStreamReadErr(err)
		}
		mLen, err := binary.ReadUvarint(r.src)
		if err != nil {
			return mapStreamReadErr(err)
		}
		if mLen == 0 || mLen > maxBlockSize*2 {
			return ErrCorrupt
		}
		pb.midLen = uint32(mLen)
	}
	if (flags & flagLZP) != 0 {
		lLen, err := binary.ReadUvarint(r.src)
		if err != nil {
			return mapStreamReadErr(err)
		}
		if lLen == 0 || lLen >= (1<<24) {
			return ErrCorrupt
		}
		pb.lzpLen = uint32(lLen)
	}

	pb.payload = make([]byte, int(compLenU))
	if _, err := io.ReadFull(r.src, pb.payload); err != nil {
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

// Read decompresses up to len(p) bytes from the stream.
func (r *Reader) Read(p []byte) (int, error) {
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
}

// Close releases pooled workspaces held by the Reader.
func (r *Reader) Close() error {
	r.releaseWS()
	return nil
}
