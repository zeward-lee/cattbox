package hpack

import (
	"bytes"
	"testing"
)

func TestAlwaysHuffmanEqualLength(t *testing.T) {
	field := HeaderField{Name: "referer", Value: "XXXX"}
	var dst bytes.Buffer
	enc := NewEncoder(&dst)
	enc.AlwaysHuffman = true
	if err := enc.WriteField(field); err != nil {
		t.Fatal(err)
	}
	want := appendIndexedNameWithMode(nil, field, 51, true, true)
	if !bytes.Equal(dst.Bytes(), want) {
		t.Fatalf("got %x want %x", dst.Bytes(), want)
	}
	if dst.Bytes()[1]&0x80 == 0 {
		t.Fatalf("Huffman bit not set: %x", dst.Bytes())
	}

	dst.Reset()
	enc = NewEncoder(&dst)
	if err := enc.WriteField(field); err != nil {
		t.Fatal(err)
	}
	if got, want := dst.Bytes(), []byte{0x73, 0x04, 'X', 'X', 'X', 'X'}; !bytes.Equal(got, want) {
		t.Fatalf("default encoding changed: got %x want %x", got, want)
	}
}
