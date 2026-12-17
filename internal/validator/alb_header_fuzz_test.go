package validator

import (
	"encoding/json"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func FuzzBindALBHeaderNeverKeepsPayloadValues(f *testing.F) {
	for _, s := range [][2]string{
		{`{"iss":"https://idp","client":"c","exp":2000000000}`, `{"sub":"u"}`},
		{`{"client":"c","exp":2000000000}`, `{"iss":"https://idp","sub":"u"}`},
		{`{"iss":"https://idp","exp":2000000000}`, `{"aud":"c","sub":"u"}`},
		{`{"iss":"https://idp","client":"c"}`, `{"exp":2000000000,"sub":"u"}`},
		{`{"iss":"https://idp","client":"c","exp":1}`, `{"exp":2000000000}`},
		{`{"iss":"https://idp","client":"c","exp":"1"}`, `{}`},
		{`{"iss":1,"client":["c"],"exp":2000000000}`, `{"iss":1,"aud":["c"]}`},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, headerJSON, payloadJSON string) {
		var header map[string]any
		mc := jwt.MapClaims{}
		if json.Unmarshal([]byte(headerJSON), &header) != nil || json.Unmarshal([]byte(payloadJSON), &mc) != nil || header == nil || mc == nil {
			t.Skip()
		}
		if bindALBHeader(mc, header) != nil {
			return
		}
		hIss, _ := header["iss"].(string)
		client, _ := header["client"].(string)
		if hIss == "" || client == "" || mc["iss"] != hIss || mc["aud"] != client {
			t.Fatalf("accepted without the header binding: header %v, claims %v", header, mc)
		}
		he, err := jwt.MapClaims{"exp": header["exp"]}.GetExpirationTime()
		if err != nil || he == nil {
			t.Fatalf("accepted without a valid header exp: %v", header["exp"])
		}
		pe, err := mc.GetExpirationTime()
		if err != nil || pe == nil || pe.After(he.Time) {
			t.Fatalf("bound exp %v outlives header exp %v", pe, he)
		}
	})
}
