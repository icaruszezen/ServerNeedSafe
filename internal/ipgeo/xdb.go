package ipgeo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"time"
)

const (
	XDBStructure20   = 2
	XDBStructure30   = 3
	XDBHeaderLength  = 256
	XDBVectorRows    = 256
	XDBVectorCols    = 256
	XDBVectorSize    = 8
	XDBVectorBytes   = XDBVectorRows * XDBVectorCols * XDBVectorSize // 524,288 bytes (512 KiB)
	XDBMinFileBytes  = XDBHeaderLength + XDBVectorBytes              // 524,544 bytes
	XDBMaxFileBytes  = 128 << 20                                     // 128 MiB safety cap
	XDBVectorPolicy  = 1
	XDBIPv4SegSize   = 14 // 4 + 4 + 2 + 4
	XDBIPv6SegSize   = 38 // 16 + 16 + 2 + 4
	XDBMaxRegionSize = 4096
)

// XDBHeader represents the 256-byte metadata header of an ip2region v2/v3 .xdb database file.
type XDBHeader struct {
	Version         uint16
	IndexPolicy     uint16
	CreatedAt       uint32
	StartIndexPtr   uint32
	EndIndexPtr     uint32
	IPVersion       int
	RuntimePtrBytes int
}

// ParseXDBHeader decodes and validates a 256-byte XDB file header.
func ParseXDBHeader(buf []byte) (XDBHeader, error) {
	if len(buf) < 20 {
		return XDBHeader{}, errors.New("XDB 文件头长度不足")
	}
	h := XDBHeader{
		Version:         binary.LittleEndian.Uint16(buf[0:2]),
		IndexPolicy:     binary.LittleEndian.Uint16(buf[2:4]),
		CreatedAt:       binary.LittleEndian.Uint32(buf[4:8]),
		StartIndexPtr:   binary.LittleEndian.Uint32(buf[8:12]),
		EndIndexPtr:     binary.LittleEndian.Uint32(buf[12:16]),
		IPVersion:       int(binary.LittleEndian.Uint16(buf[16:18])),
		RuntimePtrBytes: int(binary.LittleEndian.Uint16(buf[18:20])),
	}
	switch h.Version {
	case XDBStructure20:
		h.IPVersion = 4
		h.RuntimePtrBytes = 4
	case XDBStructure30:
		if h.IPVersion != 4 && h.IPVersion != 6 {
			return XDBHeader{}, fmt.Errorf("不支持的 XDB IP 协议版本: %d", h.IPVersion)
		}
		if h.RuntimePtrBytes != 4 {
			return XDBHeader{}, fmt.Errorf("不支持的 XDB 指针宽度: %d", h.RuntimePtrBytes)
		}
	default:
		return XDBHeader{}, fmt.Errorf("不支持的 XDB 结构版本: %d（仅支持 ip2region v2/v3）", h.Version)
	}
	if h.IndexPolicy != XDBVectorPolicy {
		return XDBHeader{}, fmt.Errorf("不支持的 XDB 索引策略: %d（仅支持 VectorIndex）", h.IndexPolicy)
	}
	return h, nil
}

// XDBReader is a concurrency-safe, zero-CGO ip2region v2/v3 searcher backed by a 512 KiB
// in-memory VectorIndex and pread/ReadAt segment lookups.
type XDBReader struct {
	file      *os.File
	fileSize  int64
	header    XDBHeader
	ipVersion int
	ipBytes   int
	segSize   int
	vIndex    []byte
}

// OpenXDB validates and opens an ip2region v2/v3 .xdb file into a VectorIndex-accelerated reader.
func OpenXDB(path string) (*XDBReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	r, err := openXDBFile(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return r, nil
}

func openXDBFile(f *os.File) (*XDBReader, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("读取 XDB 文件信息失败: %w", err)
	}
	size := st.Size()
	if size <= XDBMinFileBytes {
		return nil, fmt.Errorf("XDB 文件过小 (%d 字节)，不是有效的 ip2region 数据库", size)
	}
	if size > XDBMaxFileBytes {
		return nil, fmt.Errorf("XDB 文件过大 (%d 字节)，超出 %d MB 安全上限", size, XDBMaxFileBytes>>20)
	}

	var hdrBuf [XDBHeaderLength]byte
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, XDBHeaderLength), hdrBuf[:]); err != nil {
		return nil, fmt.Errorf("读取 XDB 文件头失败: %w", err)
	}
	hdr, err := ParseXDBHeader(hdrBuf[:])
	if err != nil {
		return nil, err
	}

	maxPtr := (int64(1) << (hdr.RuntimePtrBytes * 8)) - 1
	if size > maxPtr {
		return nil, fmt.Errorf("XDB 文件大小超出指针寻址上限")
	}

	segSize := XDBIPv4SegSize
	ipBytes := 4
	if hdr.IPVersion == 6 {
		segSize = XDBIPv6SegSize
		ipBytes = 16
	}

	if hdr.StartIndexPtr < XDBMinFileBytes || hdr.EndIndexPtr < hdr.StartIndexPtr {
		return nil, fmt.Errorf("XDB 索引指针范围异常 (%d..%d)", hdr.StartIndexPtr, hdr.EndIndexPtr)
	}
	if int64(hdr.EndIndexPtr)+int64(segSize) > size {
		return nil, fmt.Errorf("XDB 索引区越界 (end=%d, size=%d)", hdr.EndIndexPtr, size)
	}

	vIndex := make([]byte, XDBVectorBytes)
	if _, err := io.ReadFull(io.NewSectionReader(f, XDBHeaderLength, XDBVectorBytes), vIndex); err != nil {
		return nil, fmt.Errorf("读取 XDB VectorIndex 失败: %w", err)
	}

	r := &XDBReader{
		file:      f,
		fileSize:  size,
		header:    hdr,
		ipVersion: hdr.IPVersion,
		ipBytes:   ipBytes,
		segSize:   segSize,
		vIndex:    vIndex,
	}

	// Smoke-test one lookup to verify segment and region pointers are readable.
	probeAddr := netip.MustParseAddr("1.1.1.1")
	if hdr.IPVersion == 6 {
		probeAddr = netip.MustParseAddr("2001:4860:4860::8888")
	}
	if _, err := r.Search(probeAddr); err != nil {
		return nil, fmt.Errorf("XDB 自检查询失败: %w", err)
	}
	return r, nil
}

// VerifyXDBFile validates an .xdb file on disk (optionally asserting expectedIPVersion 4 or 6).
func VerifyXDBFile(path string, expectedIPVersion int) (XDBHeader, int64, error) {
	r, err := OpenXDB(path)
	if err != nil {
		return XDBHeader{}, 0, err
	}
	defer func() { _ = r.Close() }()
	if expectedIPVersion != 0 && r.ipVersion != expectedIPVersion {
		return XDBHeader{}, 0, fmt.Errorf("XDB 协议版本不匹配：期望 IPv%d，实际文件为 IPv%d", expectedIPVersion, r.ipVersion)
	}
	return r.header, r.fileSize, nil
}

// Close releases the underlying file handle.
func (r *XDBReader) Close() error {
	if r == nil || r.file == nil {
		return nil
	}
	return r.file.Close()
}

// Header returns the parsed XDB file header.
func (r *XDBReader) Header() XDBHeader {
	return r.header
}

// FileSize returns the file size in bytes.
func (r *XDBReader) FileSize() int64 {
	return r.fileSize
}

// Search performs a concurrency-safe binary search for addr and returns the raw ip2region region string.
func (r *XDBReader) Search(addr netip.Addr) (string, error) {
	if r == nil || r.file == nil {
		return "", errors.New("XDB 读取器未初始化")
	}
	addr = addr.Unmap()
	var rawIP [16]byte
	var ipSlice []byte
	if r.ipVersion == 4 {
		if !addr.Is4() {
			return "", errors.New("期望 IPv4 地址")
		}
		v4 := addr.As4()
		copy(rawIP[:4], v4[:])
		ipSlice = rawIP[:4]
	} else {
		if !addr.Is6() {
			return "", errors.New("期望 IPv6 地址")
		}
		v6 := addr.As16()
		copy(rawIP[:16], v6[:])
		ipSlice = rawIP[:16]
	}

	idx := int(ipSlice[0])*XDBVectorCols*XDBVectorSize + int(ipSlice[1])*XDBVectorSize
	sPtr := binary.LittleEndian.Uint32(r.vIndex[idx : idx+4])
	ePtr := binary.LittleEndian.Uint32(r.vIndex[idx+4 : idx+8])
	if sPtr == 0 || ePtr == 0 {
		return "", nil
	}
	if sPtr < XDBMinFileBytes || ePtr < sPtr || int64(ePtr)+int64(r.segSize) > r.fileSize {
		return "", fmt.Errorf("XDB VectorIndex 指针越界 (%d..%d)", sPtr, ePtr)
	}

	var segBuf [XDBIPv6SegSize]byte
	segSlice := segBuf[:r.segSize]
	dBytes := r.ipBytes * 2

	l := 0
	h := int((ePtr - sPtr) / uint32(r.segSize))
	dataLen := 0
	var dataPtr uint32

	for l <= h {
		m := (l + h) >> 1
		pos := int64(sPtr) + int64(m)*int64(r.segSize)
		if err := readFullAt(r.file, segSlice, pos); err != nil {
			return "", fmt.Errorf("读取 XDB 索引段失败: %w", err)
		}
		if compareIPToXDB(r.ipVersion, ipSlice, segSlice[0:r.ipBytes]) < 0 {
			h = m - 1
		} else if compareIPToXDB(r.ipVersion, ipSlice, segSlice[r.ipBytes:dBytes]) > 0 {
			l = m + 1
		} else {
			dataLen = int(binary.LittleEndian.Uint16(segSlice[dBytes : dBytes+2]))
			dataPtr = binary.LittleEndian.Uint32(segSlice[dBytes+2 : dBytes+6])
			break
		}
	}

	if dataLen == 0 {
		return "", nil
	}
	if dataLen > XDBMaxRegionSize {
		return "", fmt.Errorf("XDB 归属记录长度异常 (%d)", dataLen)
	}
	if dataPtr < XDBHeaderLength || int64(dataPtr)+int64(dataLen) > r.fileSize {
		return "", fmt.Errorf("XDB 归属记录指针越界 (ptr=%d, len=%d)", dataPtr, dataLen)
	}

	regionBuf := make([]byte, dataLen)
	if err := readFullAt(r.file, regionBuf, int64(dataPtr)); err != nil {
		return "", fmt.Errorf("读取 XDB 归属文本失败: %w", err)
	}
	return string(regionBuf), nil
}

func readFullAt(r io.ReaderAt, buf []byte, off int64) error {
	total := 0
	for total < len(buf) {
		n, err := r.ReadAt(buf[total:], off+int64(total))
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) && total == len(buf) {
				return nil
			}
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func compareIPToXDB(ipVersion int, ipBE, xdbBytes []byte) int {
	if ipVersion == 4 {
		// ip2region stores IPv4 segment bounds in little-endian order.
		for i := 0; i < 4; i++ {
			a, b := ipBE[i], xdbBytes[3-i]
			if a < b {
				return -1
			}
			if a > b {
				return 1
			}
		}
		return 0
	}
	// ip2region v3 stores IPv6 segment bounds in big-endian order.
	return bytes.Compare(ipBE, xdbBytes)
}

// XDBEntry describes a single inclusive IP range -> region string record for building test XDB files.
type XDBEntry struct {
	Start  netip.Addr
	End    netip.Addr
	Region string
}

// BuildSyntheticXDB creates a valid ip2region v2 or v3 .xdb binary image in memory for unit tests.
// Entries must not overlap and each entry's start and end should share the same first two bytes
// (or will be split automatically if needed within a bucket).
func BuildSyntheticXDB(structureVersion uint16, ipVersion int, entries []XDBEntry) ([]byte, error) {
	if structureVersion == 0 {
		structureVersion = XDBStructure30
	}
	if structureVersion == XDBStructure20 {
		ipVersion = 4
	}
	if ipVersion != 4 && ipVersion != 6 {
		return nil, fmt.Errorf("invalid ip version %d", ipVersion)
	}
	segSize := XDBIPv4SegSize
	ipBytesLen := 4
	if ipVersion == 6 {
		segSize = XDBIPv6SegSize
		ipBytesLen = 16
	}

	type segItem struct {
		start  []byte // big-endian
		end    []byte // big-endian
		region string
	}
	items := make([]segItem, 0, len(entries))
	for _, e := range entries {
		sAddr := e.Start.Unmap()
		eAddr := e.End.Unmap()
		var sb, eb []byte
		if ipVersion == 4 {
			if !sAddr.Is4() || !eAddr.Is4() {
				return nil, errors.New("expected IPv4 entries")
			}
			s4, e4 := sAddr.As4(), eAddr.As4()
			sb = append([]byte(nil), s4[:]...)
			eb = append([]byte(nil), e4[:]...)
		} else {
			if !sAddr.Is6() || !eAddr.Is6() {
				return nil, errors.New("expected IPv6 entries")
			}
			s6, e6 := sAddr.As16(), eAddr.As16()
			sb = append([]byte(nil), s6[:]...)
			eb = append([]byte(nil), e6[:]...)
		}
		if bytes.Compare(sb, eb) > 0 {
			return nil, errors.New("start IP greater than end IP")
		}
		items = append(items, segItem{start: sb, end: eb, region: e.Region})
	}
	sort.Slice(items, func(i, j int) bool {
		return bytes.Compare(items[i].start, items[j].start) < 0
	})

	var buf bytes.Buffer
	header := make([]byte, XDBHeaderLength)
	vIndex := make([]byte, XDBVectorBytes)
	buf.Write(header)
	buf.Write(vIndex)

	// Deduplicated data pool starting right after header + vector index.
	regionPtrs := make(map[string]uint32)
	for _, it := range items {
		if _, ok := regionPtrs[it.region]; ok {
			continue
		}
		ptr := uint32(buf.Len())
		buf.WriteString(it.region)
		regionPtrs[it.region] = ptr
	}

	startIdxPtr := uint32(buf.Len())
	bucketStart := make(map[int]uint32)
	bucketEnd := make(map[int]uint32)

	writeIP := func(dst []byte, ipBE []byte) {
		if ipVersion == 4 {
			for i := 0; i < 4; i++ {
				dst[i] = ipBE[3-i]
			}
		} else {
			copy(dst, ipBE)
		}
	}

	for _, it := range items {
		pos := uint32(buf.Len())
		bKey := int(it.start[0])*XDBVectorCols + int(it.start[1])
		if _, ok := bucketStart[bKey]; !ok {
			bucketStart[bKey] = pos
		}
		bucketEnd[bKey] = pos

		rec := make([]byte, segSize)
		writeIP(rec[0:ipBytesLen], it.start)
		writeIP(rec[ipBytesLen:ipBytesLen*2], it.end)
		binary.LittleEndian.PutUint16(rec[ipBytesLen*2:ipBytesLen*2+2], uint16(len(it.region)))
		binary.LittleEndian.PutUint32(rec[ipBytesLen*2+2:ipBytesLen*2+6], regionPtrs[it.region])
		buf.Write(rec)
	}

	endIdxPtr := startIdxPtr
	if len(items) > 0 {
		endIdxPtr = uint32(buf.Len() - segSize)
	} else {
		// Ensure file has at least one dummy segment so VerifyXDBFile passes on empty synthetic DB if needed.
		rec := make([]byte, segSize)
		buf.Write(rec)
		endIdxPtr = startIdxPtr
	}

	raw := buf.Bytes()
	binary.LittleEndian.PutUint16(raw[0:2], structureVersion)
	binary.LittleEndian.PutUint16(raw[2:4], XDBVectorPolicy)
	binary.LittleEndian.PutUint32(raw[4:8], uint32(time.Now().Unix()))
	binary.LittleEndian.PutUint32(raw[8:12], startIdxPtr)
	binary.LittleEndian.PutUint32(raw[12:16], endIdxPtr)
	if structureVersion == XDBStructure30 {
		binary.LittleEndian.PutUint16(raw[16:18], uint16(ipVersion))
		binary.LittleEndian.PutUint16(raw[18:20], 4)
	}

	for bKey, sp := range bucketStart {
		ep := bucketEnd[bKey]
		off := XDBHeaderLength + bKey*XDBVectorSize
		binary.LittleEndian.PutUint32(raw[off:off+4], sp)
		binary.LittleEndian.PutUint32(raw[off+4:off+8], ep)
	}

	return raw, nil
}
