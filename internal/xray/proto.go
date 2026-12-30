package xray

import (
	"encoding/binary"
	"errors"
)

// Minimal protobuf wire helpers for the handful of Xray API messages we call.
const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

func pbAppendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func pbAppendTag(b []byte, field, wire int) []byte {
	return pbAppendVarint(b, uint64(field)<<3|uint64(wire))
}

func pbAppendString(b []byte, field int, s string) []byte {
	if s == "" {
		return b
	}
	b = pbAppendTag(b, field, wireBytes)
	b = pbAppendVarint(b, uint64(len(s)))
	return append(b, s...)
}

func pbAppendBytes(b []byte, field int, v []byte) []byte {
	if len(v) == 0 {
		return b
	}
	b = pbAppendTag(b, field, wireBytes)
	b = pbAppendVarint(b, uint64(len(v)))
	return append(b, v...)
}

// pbAppendMessage always writes the field, even for an empty payload.
func pbAppendMessage(b []byte, field int, msg []byte) []byte {
	b = pbAppendTag(b, field, wireBytes)
	b = pbAppendVarint(b, uint64(len(msg)))
	return append(b, msg...)
}

func pbAppendBool(b []byte, field int, v bool) []byte {
	if !v {
		return b
	}
	b = pbAppendTag(b, field, wireVarint)
	return pbAppendVarint(b, 1)
}

type pbField struct {
	num    int
	wire   int
	varint uint64
	bytes  []byte
}

func pbReadVarint(b []byte) (uint64, int, error) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		v |= uint64(c&0x7f) << (7 * uint(i))
		if c < 0x80 {
			return v, i + 1, nil
		}
	}
	return 0, 0, errors.New("protobuf: bad varint")
}

func pbParse(data []byte) ([]pbField, error) {
	var out []pbField
	for len(data) > 0 {
		tag, n, err := pbReadVarint(data)
		if err != nil {
			return nil, err
		}
		data = data[n:]
		f := pbField{num: int(tag >> 3), wire: int(tag & 7)}
		if f.num <= 0 {
			return nil, errors.New("protobuf: invalid field number")
		}
		switch f.wire {
		case wireVarint:
			v, n, err := pbReadVarint(data)
			if err != nil {
				return nil, err
			}
			f.varint = v
			data = data[n:]
		case wireBytes:
			l, n, err := pbReadVarint(data)
			if err != nil {
				return nil, err
			}
			data = data[n:]
			if l > uint64(len(data)) {
				return nil, errors.New("protobuf: truncated field")
			}
			f.bytes = data[:l]
			data = data[l:]
		case wireFixed64:
			if len(data) < 8 {
				return nil, errors.New("protobuf: truncated fixed64")
			}
			f.varint = binary.LittleEndian.Uint64(data[:8])
			data = data[8:]
		case wireFixed32:
			if len(data) < 4 {
				return nil, errors.New("protobuf: truncated fixed32")
			}
			f.varint = uint64(binary.LittleEndian.Uint32(data[:4]))
			data = data[4:]
		default:
			return nil, errors.New("protobuf: unsupported wire type")
		}
		out = append(out, f)
	}
	return out, nil
}
