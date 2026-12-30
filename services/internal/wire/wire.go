// Package wire provides minimal protobuf wire encoding/decoding and gRPC
// 5-byte length-prefixed framing for Virtax's Hosted and Guest contracts
// without requiring protoc or heavy generated stubs.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Virtax Hook enum values from guest/init/proto/virtax/init/init.proto.
const (
	HookBeforeCapture       int32 = 0
	HookAfterStartFromPoint int32 = 1
	HookAfterWake           int32 = 2
)

// Placed is the subset of virtax.cluster.Placed needed for identity checks.
type Placed struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
	Tags   []string          `json:"tags"`
}

// ConfigureRequest corresponds to virtax.init.ConfigureRequest.
type ConfigureRequest struct {
	Config  string
	Machine string
	Why     int32
}

// HookRequest corresponds to virtax.init.HookRequest.
type HookRequest struct {
	Moment int32
}

// FrameGRPC wraps raw protobuf bytes in a single uncompressed gRPC message frame.
func FrameGRPC(msg []byte) []byte {
	out := make([]byte, 5+len(msg))
	out[0] = 0 // uncompressed
	binary.BigEndian.PutUint32(out[1:5], uint32(len(msg)))
	copy(out[5:], msg)
	return out
}

// ReadGRPCFrame reads a single uncompressed gRPC message frame from r.
func ReadGRPCFrame(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0 {
		return nil, fmt.Errorf("unsupported grpc compression flag: %d", hdr[0])
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > 16*1024*1024 {
		return nil, fmt.Errorf("grpc frame too large: %d bytes", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func appendTag(dst []byte, fieldNum uint64, wireType uint64) []byte {
	return binary.AppendUvarint(dst, (fieldNum<<3)|wireType)
}

func appendString(dst []byte, fieldNum uint64, s string) []byte {
	if s == "" {
		return dst
	}
	dst = appendTag(dst, fieldNum, 2)
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func appendBool(dst []byte, fieldNum uint64, v bool) []byte {
	if !v {
		return dst
	}
	dst = appendTag(dst, fieldNum, 0)
	return append(dst, 1)
}

func appendVarint(dst []byte, fieldNum uint64, v uint64) []byte {
	if v == 0 {
		return dst
	}
	dst = appendTag(dst, fieldNum, 0)
	return binary.AppendUvarint(dst, v)
}

func appendBytes(dst []byte, fieldNum uint64, b []byte) []byte {
	if len(b) == 0 {
		return dst
	}
	dst = appendTag(dst, fieldNum, 2)
	dst = binary.AppendUvarint(dst, uint64(len(b)))
	return append(dst, b...)
}

// EncodeWhoIsRequest encodes virtax.cluster.WhoIsRequest { string address = 1 }.
func EncodeWhoIsRequest(address string) []byte {
	return appendString(nil, 1, address)
}

// EncodeConfigureAnswer encodes virtax.init.ConfigureAnswer { bool configured = 1 }.
func EncodeConfigureAnswer(configured bool) []byte {
	return appendBool(nil, 1, configured)
}

// EncodeHookAnswer encodes virtax.init.HookAnswer { bool done = 1 }.
func EncodeHookAnswer(done bool) []byte {
	return appendBool(nil, 1, done)
}

// EncodeHookRequest encodes virtax.init.HookRequest { Hook moment = 1 } (for tests).
func EncodeHookRequest(moment int32) []byte {
	return appendVarint(nil, 1, uint64(moment))
}

// EncodeConfigureRequest encodes virtax.init.ConfigureRequest (for tests).
func EncodeConfigureRequest(req ConfigureRequest) []byte {
	var out []byte
	out = appendString(out, 1, req.Config)
	out = appendString(out, 2, req.Machine)
	out = appendVarint(out, 3, uint64(req.Why))
	return out
}

// EncodePlaced encodes virtax.cluster.Placed subset (for tests).
func EncodePlaced(p Placed) []byte {
	var out []byte
	out = appendString(out, 1, p.ID)
	out = appendString(out, 10, p.Name)
	for k, v := range p.Labels {
		var entry []byte
		entry = appendString(entry, 1, k)
		entry = appendString(entry, 2, v)
		out = appendBytes(out, 11, entry)
	}
	for _, t := range p.Tags {
		out = appendString(out, 12, t)
	}
	return out
}

func skipField(data []byte, wireType uint64) ([]byte, error) {
	switch wireType {
	case 0: // varint
		_, n := binary.Uvarint(data)
		if n <= 0 {
			return nil, errors.New("invalid varint")
		}
		return data[n:], nil
	case 1: // 64-bit
		if len(data) < 8 {
			return nil, errors.New("truncated 64-bit field")
		}
		return data[8:], nil
	case 2: // length-delimited
		l, n := binary.Uvarint(data)
		if n <= 0 || uint64(len(data)-n) < l {
			return nil, errors.New("truncated length-delimited field")
		}
		return data[uint64(n)+l:], nil
	case 5: // 32-bit
		if len(data) < 4 {
			return nil, errors.New("truncated 32-bit field")
		}
		return data[4:], nil
	default:
		return nil, fmt.Errorf("unsupported protobuf wire type: %d", wireType)
	}
}

func readLenDelimited(data []byte) (field []byte, rest []byte, err error) {
	l, n := binary.Uvarint(data)
	if n <= 0 || uint64(len(data)-n) < l {
		return nil, nil, errors.New("truncated length-delimited field")
	}
	end := uint64(n) + l
	return data[n:end], data[end:], nil
}

func decodeMapEntry(data []byte) (string, string, error) {
	var k, v string
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			return "", "", errors.New("invalid map entry tag")
		}
		data = data[n:]
		num, wt := tag>>3, tag&0x7
		if wt == 2 && (num == 1 || num == 2) {
			raw, rest, err := readLenDelimited(data)
			if err != nil {
				return "", "", err
			}
			if num == 1 {
				k = string(raw)
			} else {
				v = string(raw)
			}
			data = rest
			continue
		}
		var err error
		data, err = skipField(data, wt)
		if err != nil {
			return "", "", err
		}
	}
	return k, v, nil
}

// DecodePlaced decodes id (1), name (10), labels (11), and tags (12) from Placed.
func DecodePlaced(data []byte) (Placed, error) {
	out := Placed{Labels: make(map[string]string)}
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			return out, errors.New("invalid tag")
		}
		data = data[n:]
		num, wt := tag>>3, tag&0x7
		if wt == 2 {
			raw, rest, err := readLenDelimited(data)
			if err != nil {
				return out, err
			}
			switch num {
			case 1:
				out.ID = string(raw)
			case 10:
				out.Name = string(raw)
			case 11:
				k, v, err := decodeMapEntry(raw)
				if err != nil {
					return out, err
				}
				out.Labels[k] = v
			case 12:
				out.Tags = append(out.Tags, string(raw))
			}
			data = rest
			continue
		}
		var err error
		data, err = skipField(data, wt)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// DecodeConfigureRequest decodes virtax.init.ConfigureRequest.
func DecodeConfigureRequest(data []byte) (ConfigureRequest, error) {
	var out ConfigureRequest
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			return out, errors.New("invalid tag")
		}
		data = data[n:]
		num, wt := tag>>3, tag&0x7
		switch {
		case num == 1 && wt == 2:
			raw, rest, err := readLenDelimited(data)
			if err != nil {
				return out, err
			}
			out.Config = string(raw)
			data = rest
		case num == 2 && wt == 2:
			raw, rest, err := readLenDelimited(data)
			if err != nil {
				return out, err
			}
			out.Machine = string(raw)
			data = rest
		case num == 3 && wt == 0:
			v, vn := binary.Uvarint(data)
			if vn <= 0 {
				return out, errors.New("invalid why varint")
			}
			out.Why = int32(v)
			data = data[vn:]
		default:
			var err error
			data, err = skipField(data, wt)
			if err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

// DecodeHookRequest decodes virtax.init.HookRequest.
func DecodeHookRequest(data []byte) (HookRequest, error) {
	var out HookRequest
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			return out, errors.New("invalid tag")
		}
		data = data[n:]
		num, wt := tag>>3, tag&0x7
		if num == 1 && wt == 0 {
			v, vn := binary.Uvarint(data)
			if vn <= 0 {
				return out, errors.New("invalid moment varint")
			}
			out.Moment = int32(v)
			data = data[vn:]
			continue
		}
		var err error
		data, err = skipField(data, wt)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}
