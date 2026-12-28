package httpx

import (
	"strings"
	"testing"
)

func TestDecodeStrictJSON(t *testing.T) {
	type request struct {
		Name string `json:"name"`
	}
	var got request
	if err := DecodeStrictJSON(strings.NewReader(`{"name":"client-a"}`), 64, &got); err != nil {
		t.Fatalf("DecodeStrictJSON() error = %v", err)
	}
	if got.Name != "client-a" {
		t.Fatalf("Name = %q", got.Name)
	}
}

func TestDecodeStrictJSONRejectsDuplicateAndUnknownFields(t *testing.T) {
	type request struct {
		Name string `json:"name"`
	}
	for _, input := range []string{
		`{"name":"a","name":"b"}`,
		`{"Name":"a","name":"b"}`,
		`{"name":"a","unexpected":true}`,
		`{"name":"a"}{"name":"b"}`,
		`[]`,
	} {
		var got request
		if err := DecodeStrictJSON(strings.NewReader(input), 128, &got); err == nil {
			t.Errorf("DecodeStrictJSON(%q) unexpectedly succeeded", input)
		}
	}
}

func TestDecodeStrictJSONEnforcesLimit(t *testing.T) {
	var got map[string]string
	if err := DecodeStrictJSON(strings.NewReader(`{"name":"too-long"}`), 4, &got); err != ErrBodyTooLarge {
		t.Fatalf("error = %v, want ErrBodyTooLarge", err)
	}
}

func FuzzDecodeStrictJSON(f *testing.F) {
	f.Add(`{"name":"a"}`)
	f.Add(`{"name":"a","name":"b"}`)
	f.Add(`{"Name":"a","name":"b"}`)
	f.Add(`{"name":null}`)
	f.Fuzz(func(t *testing.T, input string) {
		var got struct {
			Name string `json:"name"`
		}
		err := DecodeStrictJSON(strings.NewReader(input), 4096, &got)
		if len(input) > 4096 && err == nil {
			t.Fatal("oversized body accepted")
		}
	})
}
