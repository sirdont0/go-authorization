package httpx

import (
	"errors"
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

type failingJSONReader struct{}

func (failingJSONReader) Read([]byte) (int, error) { return 0, errors.New("synthetic reader failure") }

func TestDecodeStrictJSONRejectsMalformedAndNestedAmbiguousBodies(t *testing.T) {
	type request struct {
		Name  string `json:"name"`
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	cases := []struct {
		name  string
		input string
	}{
		{name: "empty", input: ""},
		{name: "malformed object", input: `{"name":`},
		{name: "unterminated object", input: `{"name":"a"`},
		{name: "nested duplicate", input: `{"items":[{"id":"a","ID":"b"}]}`},
		{name: "trailing garbage", input: `{"name":"a"} trailing`},
		{name: "wrong field type", input: `{"name":42}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got request
			if err := DecodeStrictJSON(strings.NewReader(tc.input), 256, &got); err == nil {
				t.Fatal("DecodeStrictJSON() accepted malformed or ambiguous input")
			}
		})
	}
}

func TestDecodeStrictJSONRejectsInvalidLimitAndReaderFailure(t *testing.T) {
	var got map[string]string
	if err := DecodeStrictJSON(strings.NewReader(`{"name":"a"}`), 0, &got); err == nil {
		t.Fatal("zero body limit was accepted")
	}
	if err := DecodeStrictJSON(failingJSONReader{}, 64, &got); err == nil {
		t.Fatal("reader failure was concealed")
	}
}

func TestDecodeStrictJSONAcceptsNestedArraysAndWhitespace(t *testing.T) {
	type request struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	var got request
	if err := DecodeStrictJSON(strings.NewReader(" {\"items\":[{\"id\":\"a\"},{\"id\":\"b\"}]} \n"), 128, &got); err != nil {
		t.Fatalf("DecodeStrictJSON() rejected valid nested JSON: %v", err)
	}
	if len(got.Items) != 2 || got.Items[0].ID != "a" || got.Items[1].ID != "b" {
		t.Fatalf("unexpected decoded items: %+v", got.Items)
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
