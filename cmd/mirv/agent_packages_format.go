// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strconv"
	"strings"
)

const (
	agentPackageBootstrapSize = 768
	agentPackageMarker        = "MIRV-BOOTSTRAP-PLACEHOLDER-V1"
	agentMSIBootstrapSize     = 1024
	agentMSIMarker            = "MIRV-BOOTSTRAP-BASE64-PLACEHOLDER-V1"
)

func patchASCIIPackage(data []byte, marker string, size int, padding byte, replacement []byte) ([]byte, error) {
	if len(replacement) != size {
		return nil, errors.New("invalid bootstrap replacement")
	}
	needle := []byte(marker)
	if bytes.Count(data, needle) != 1 {
		return nil, errors.New("package bootstrap placeholder not found")
	}
	offset := bytes.Index(data, needle)
	if offset < 0 || offset+size > len(data) {
		return nil, errors.New("package bootstrap placeholder invalid")
	}
	for _, value := range data[offset+len(needle) : offset+size] {
		if value != padding {
			return nil, errors.New("package bootstrap placeholder invalid")
		}
	}
	out := append([]byte(nil), data...)
	copy(out[offset:offset+size], replacement)
	return out, nil
}

func patchAgentEXE(data, paddedJSON []byte) ([]byte, error) {
	patched, err := patchASCIIPackage(data, agentPackageMarker, agentPackageBootstrapSize, ' ', paddedJSON)
	if err != nil {
		return nil, err
	}
	return updateNSISCrc(patched)
}

// updateNSISCrc recomputes the optional NSIS installer CRC after patching an
// uncompressed placeholder inside the installer data. NSIS validates the
// little-endian CRC32 over bytes [512:len-4] when CRCCheck is enabled.
func updateNSISCrc(data []byte) ([]byte, error) {
	signature := []byte{0xef, 0xbe, 0xad, 0xde, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'}
	found := 0
	for search := 0; search+len(signature) <= len(data); {
		index := bytes.Index(data[search:], signature)
		if index < 0 {
			break
		}
		position := search + index
		search = position + 1
		if position < 4 {
			continue
		}
		header := position - 4
		flags := binary.LittleEndian.Uint32(data[header:position])
		if flags&^uint32(0xf) != 0 || header+28 > len(data) || header < 512 || len(data) < header+4 {
			continue
		}
		headerLength := binary.LittleEndian.Uint32(data[position+16 : position+20])
		followingLength := binary.LittleEndian.Uint32(data[position+20 : position+24])
		if headerLength == 0 || headerLength > 1<<26 || uint64(header)+uint64(followingLength) != uint64(len(data)) {
			continue
		}
		found++
		if flags&4 != 0 { // FH_FLAGS_NO_CRC: no trailer is present.
			return data, nil
		}
		if len(data) < 516 {
			return nil, errors.New("invalid nsis installer crc layout")
		}
		checksum := crc32.ChecksumIEEE(data[512 : len(data)-4])
		binary.LittleEndian.PutUint32(data[len(data)-4:], checksum)
	}
	if found != 1 {
		return nil, errors.New("nsis installer header not found")
	}
	return data, nil
}

func patchAgentMSI(data, paddedJSON []byte) ([]byte, error) {
	encoded := []byte(base64.StdEncoding.EncodeToString(paddedJSON))
	return patchASCIIPackage(data, agentMSIMarker, agentMSIBootstrapSize, 'A', encoded)
}

type arEntry struct {
	header [60]byte
	name   string
	data   []byte
}

func patchAgentDEB(data, paddedJSON []byte) ([]byte, error) {
	if len(data) < 8 || string(data[:8]) != "!<arch>\n" {
		return nil, errors.New("invalid deb archive")
	}
	var entries []arEntry
	offset := 8
	for offset < len(data) {
		if offset+60 > len(data) {
			return nil, errors.New("invalid deb archive entry")
		}
		var entry arEntry
		copy(entry.header[:], data[offset:offset+60])
		if entry.header[58] != '`' || entry.header[59] != '\n' {
			return nil, errors.New("invalid deb archive header")
		}
		entry.name = strings.TrimRight(string(entry.header[:16]), " ")
		entry.name = strings.TrimRight(entry.name, "/")
		size, err := strconv.Atoi(strings.TrimSpace(string(entry.header[48:58])))
		if err != nil || size < 0 || offset+60+size > len(data) {
			return nil, errors.New("invalid deb archive entry size")
		}
		entry.data = data[offset+60 : offset+60+size]
		entries = append(entries, entry)
		offset += 60 + size
		if size%2 == 1 {
			if offset >= len(data) {
				return nil, errors.New("invalid deb archive padding")
			}
			offset++
		}
	}
	found := false
	for index := range entries {
		if entries[index].name != "data.tar.gz" {
			continue
		}
		zr, err := gzip.NewReader(bytes.NewReader(entries[index].data))
		if err != nil {
			return nil, errors.New("invalid deb payload")
		}
		tarData, err := io.ReadAll(zr)
		closeErr := zr.Close()
		if err != nil || closeErr != nil {
			return nil, errors.New("invalid deb payload")
		}
		if err := patchTarBootstrap(tarData, paddedJSON); err != nil {
			return nil, err
		}
		var compressed bytes.Buffer
		zw := gzip.NewWriter(&compressed)
		if _, err := zw.Write(tarData); err != nil {
			return nil, errors.New("compress deb payload failed")
		}
		if err := zw.Close(); err != nil {
			return nil, errors.New("compress deb payload failed")
		}
		entries[index].data = compressed.Bytes()
		copy(entries[index].header[48:58], []byte(fmt.Sprintf("%-10d", len(entries[index].data))))
		found = true
		break
	}
	if !found {
		return nil, errors.New("deb payload not found")
	}
	var out bytes.Buffer
	out.WriteString("!<arch>\n")
	for _, entry := range entries {
		out.Write(entry.header[:])
		out.Write(entry.data)
		if len(entry.data)%2 == 1 {
			out.WriteByte('\n')
		}
	}
	return out.Bytes(), nil
}

func parseTarOctal(field []byte) (int64, bool) {
	text := strings.Trim(string(bytes.Trim(field, "\x00 ")), " \x00")
	if text == "" {
		return 0, true
	}
	value, err := strconv.ParseInt(text, 8, 64)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}

func patchTarBootstrap(tarData, paddedJSON []byte) error {
	offset := 0
	longName := ""
	for offset+512 <= len(tarData) {
		header := tarData[offset : offset+512]
		if bytes.Equal(header, make([]byte, 512)) {
			return errors.New("deb payload bootstrap placeholder not found")
		}
		size, ok := parseTarOctal(header[124:136])
		if !ok || size < 0 || offset+512+int(size) > len(tarData) {
			return errors.New("invalid deb tar header")
		}
		typeFlag := header[156]
		dataStart := offset + 512
		name := string(bytes.TrimRight(header[:100], "\x00"))
		if prefix := string(bytes.TrimRight(header[345:500], "\x00")); prefix != "" {
			name = prefix + "/" + name
		}
		if typeFlag == 'L' {
			longName = string(bytes.TrimRight(tarData[dataStart:dataStart+int(size)], "\x00"))
		} else if typeFlag == 'x' || typeFlag == 'g' {
			// PAX headers do not affect our fixed short package paths.
		} else {
			if longName != "" {
				name = longName
				longName = ""
			}
			normalized := strings.TrimLeft(strings.TrimPrefix(name, "./"), "/")
			if normalized == "etc/mirv-agent/embedded-bootstrap.json" {
				if int(size) != len(paddedJSON) {
					return errors.New("deb bootstrap placeholder size mismatch")
				}
				copy(tarData[dataStart:dataStart+int(size)], paddedJSON)
				return nil
			}
		}
		step := 512 + ((int(size) + 511) / 512 * 512)
		if step <= 0 || offset+step > len(tarData) {
			return errors.New("invalid deb tar layout")
		}
		offset += step
	}
	return errors.New("deb payload bootstrap placeholder not found")
}

type rpmHeaderEntry struct {
	tag    uint32
	kind   uint32
	offset uint32
	count  uint32
}

type rpmHeader struct {
	start     int
	end       int
	dataStart int
	entries   []rpmHeaderEntry
}

func parseRPMHeader(data []byte, offset int) (rpmHeader, error) {
	if offset < 0 || offset+16 > len(data) || !bytes.Equal(data[offset:offset+8], []byte{0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00}) {
		return rpmHeader{}, errors.New("invalid rpm header")
	}
	count := binary.BigEndian.Uint32(data[offset+8 : offset+12])
	dataSize := binary.BigEndian.Uint32(data[offset+12 : offset+16])
	if count > 4096 || dataSize > 1<<20 {
		return rpmHeader{}, errors.New("invalid rpm header bounds")
	}
	dataStart := offset + 16 + int(count)*16
	end := dataStart + int(dataSize)
	if end > len(data) {
		return rpmHeader{}, errors.New("invalid rpm header length")
	}
	entries := make([]rpmHeaderEntry, 0, count)
	for index := 0; index < int(count); index++ {
		pos := offset + 16 + index*16
		entries = append(entries, rpmHeaderEntry{
			tag:    binary.BigEndian.Uint32(data[pos : pos+4]),
			kind:   binary.BigEndian.Uint32(data[pos+4 : pos+8]),
			offset: binary.BigEndian.Uint32(data[pos+8 : pos+12]),
			count:  binary.BigEndian.Uint32(data[pos+12 : pos+16]),
		})
	}
	return rpmHeader{start: offset, end: end, dataStart: dataStart, entries: entries}, nil
}

func (header rpmHeader) find(tag uint32) (rpmHeaderEntry, bool) {
	for _, entry := range header.entries {
		if entry.tag == tag {
			return entry, true
		}
	}
	return rpmHeaderEntry{}, false
}

func align8(value int) int { return (value + 7) / 8 * 8 }

func patchCPIOBootstrap(raw, paddedJSON []byte) ([]byte, error) {
	offset := 0
	for offset+110 <= len(raw) {
		header := raw[offset : offset+110]
		magic := string(header[:6])
		if magic != "070701" && magic != "070702" {
			return nil, errors.New("invalid rpm cpio payload")
		}
		hexField := func(start, end int) (int, bool) {
			value, err := strconv.ParseInt(string(header[start:end]), 16, 64)
			return int(value), err == nil
		}
		size, ok1 := hexField(54, 62)
		nameSize, ok2 := hexField(94, 102)
		if !ok1 || !ok2 || size < 0 || nameSize < 1 || offset+110+nameSize > len(raw) {
			return nil, errors.New("invalid rpm cpio header")
		}
		name := string(bytes.TrimRight(raw[offset+110:offset+110+nameSize], "\x00"))
		dataStart := (offset + 110 + nameSize + 3) &^ 3
		if dataStart+size > len(raw) {
			return nil, errors.New("invalid rpm cpio data")
		}
		normalized := strings.TrimLeft(strings.TrimPrefix(name, "."), "/")
		if normalized == "etc/mirv-agent/embedded-bootstrap.json" {
			if size != len(paddedJSON) {
				return nil, errors.New("rpm bootstrap placeholder size mismatch")
			}
			copy(raw[dataStart:dataStart+size], paddedJSON)
			return raw, nil
		}
		if name == "TRAILER!!!" {
			break
		}
		offset = (dataStart + size + 3) &^ 3
	}
	return nil, errors.New("rpm bootstrap placeholder not found")
}

func patchAgentRPM(data, paddedJSON []byte) ([]byte, error) {
	if len(data) < 96 {
		return nil, errors.New("invalid rpm package")
	}
	sig, err := parseRPMHeader(data, 96)
	if err != nil {
		return nil, err
	}
	mainOffset := align8(sig.end)
	mainHeader, err := parseRPMHeader(data, mainOffset)
	if err != nil {
		return nil, err
	}
	payload := data[mainHeader.end:]
	zr, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, errors.New("invalid rpm payload")
	}
	rawCPIO, err := io.ReadAll(zr)
	closeErr := zr.Close()
	if err != nil || closeErr != nil {
		return nil, errors.New("invalid rpm payload")
	}
	original := append([]byte(nil), rawCPIO...)
	// Locate the placeholder bytes before replacing them in place.
	placeholderOffset, err := findCPIOBootstrapOffset(original)
	if err != nil {
		return nil, err
	}
	oldFileDigest := sha256.Sum256(original[placeholderOffset : placeholderOffset+len(paddedJSON)])
	if _, err := patchCPIOBootstrap(rawCPIO, paddedJSON); err != nil {
		return nil, err
	}
	newPayload, err := gzipBytes(rawCPIO)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), data[:mainHeader.end]...)
	mainBase := mainHeader.dataStart
	fileDigestEntry, ok := mainHeader.find(1035)
	if !ok || fileDigestEntry.kind != 8 {
		return nil, errors.New("rpm file digest missing")
	}
	oldHex := hex.EncodeToString(oldFileDigest[:])
	newHex := hex.EncodeToString(sha256Sum(paddedJSON))
	digestOffset := mainBase + int(fileDigestEntry.offset)
	if digestOffset >= mainHeader.end {
		return nil, errors.New("rpm file digest bounds")
	}
	replaced := false
	pos := digestOffset
	for index := 0; index < int(fileDigestEntry.count); index++ {
		end := bytes.IndexByte(out[pos:mainHeader.end], 0)
		if end < 0 {
			return nil, errors.New("rpm file digest malformed")
		}
		value := string(out[pos : pos+end])
		if value == oldHex {
			copy(out[pos:pos+end], newHex)
			replaced = true
		}
		pos += end + 1
	}
	if !replaced {
		return nil, errors.New("rpm bootstrap digest missing")
	}
	patchHeaderString(out, mainHeader, 5092, hex.EncodeToString(sha256Sum(newPayload)))
	patchHeaderString(out, mainHeader, 5097, hex.EncodeToString(sha256Sum(rawCPIO)))
	patchHeaderString(out, sig, 269, hex.EncodeToString(sha1Sum(out[mainOffset:mainHeader.end])))
	mainBytes := out[mainOffset:mainHeader.end]
	patchHeaderString(out, sig, 273, hex.EncodeToString(sha256Sum(mainBytes)))
	combined := append(append([]byte(nil), mainBytes...), newPayload...)
	patchHeaderUint32(out, sig, 1000, uint32(len(combined)))
	if entry, ok := sig.find(1004); ok && entry.kind == 7 && entry.count == 16 && int(entry.offset)+16 <= sig.end-sig.dataStart {
		sum := md5.Sum(combined)
		copy(out[sig.dataStart+int(entry.offset):sig.dataStart+int(entry.offset)+16], sum[:])
	}
	patchHeaderUint32(out, sig, 1007, uint32(len(rawCPIO)))
	out = append(out, newPayload...)
	return out, nil
}

func findCPIOBootstrapOffset(raw []byte) (int, error) {
	offset := 0
	for offset+110 <= len(raw) {
		header := raw[offset : offset+110]
		magic := string(header[:6])
		if magic != "070701" && magic != "070702" {
			return 0, errors.New("invalid rpm cpio payload")
		}
		parseHex := func(start, end int) (int, bool) {
			value, err := strconv.ParseInt(string(header[start:end]), 16, 64)
			return int(value), err == nil
		}
		size, ok1 := parseHex(54, 62)
		nameSize, ok2 := parseHex(94, 102)
		if !ok1 || !ok2 || size < 0 || nameSize < 1 || offset+110+nameSize > len(raw) {
			return 0, errors.New("invalid rpm cpio header")
		}
		name := string(bytes.TrimRight(raw[offset+110:offset+110+nameSize], "\x00"))
		dataStart := (offset + 110 + nameSize + 3) &^ 3
		if dataStart+size > len(raw) {
			return 0, errors.New("invalid rpm cpio data")
		}
		normalized := strings.TrimLeft(strings.TrimPrefix(name, "."), "/")
		if normalized == "etc/mirv-agent/embedded-bootstrap.json" {
			if size != agentPackageBootstrapSize {
				return 0, errors.New("rpm bootstrap placeholder size mismatch")
			}
			return dataStart, nil
		}
		if name == "TRAILER!!!" {
			break
		}
		offset = (dataStart + size + 3) &^ 3
	}
	return 0, errors.New("rpm bootstrap placeholder not found")
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func sha1Sum(data []byte) []byte {
	sum := sha1.Sum(data)
	return sum[:]
}

func gzipBytes(data []byte) ([]byte, error) {
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	if _, err := writer.Write(data); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func patchHeaderString(out []byte, header rpmHeader, tag uint32, value string) {
	entry, ok := header.find(tag)
	if !ok || (entry.kind != 6 && entry.kind != 8 && entry.kind != 9) {
		return
	}
	pos := header.dataStart + int(entry.offset)
	if pos+len(value) > header.end {
		return
	}
	copy(out[pos:pos+len(value)], value)
}

func patchHeaderUint32(out []byte, header rpmHeader, tag uint32, value uint32) {
	entry, ok := header.find(tag)
	if !ok || entry.kind != 4 || entry.count != 1 {
		return
	}
	pos := header.dataStart + int(entry.offset)
	if pos+4 > header.end {
		return
	}
	binary.BigEndian.PutUint32(out[pos:pos+4], value)
}
