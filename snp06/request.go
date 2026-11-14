package snp06

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/soprinter/go-sharenote/v2/nip98"
)

// OrdersURL is `<url>/orders` for a provider announcement's url.
func OrdersURL(base string) string { return base + "/orders" }

// OrderURL is `<url>/orders/<id>`.
func OrderURL(base, id string) string { return base + "/orders/" + id }

// PostOrder returns the JSON body of an order and its `Authorization` header: a NIP-98 event signed by the ordering
// key over `POST <url>/orders` with the body's payload tag. Resending after a `402` needs a new call with Quote set:
// every request carries a new NIP-98 event.
func PostOrder(secretKey, base string, o *Order, now time.Time) (body []byte, authorization string, err error) {
	body, err = json.Marshal(o)
	if err != nil {
		return nil, "", err
	}
	ev, err := nip98.Build(secretKey, nip98.Request{URL: OrdersURL(base), Method: http.MethodPost, Body: body}, now)
	if err != nil {
		return nil, "", err
	}
	return body, nip98.Authorization(&ev), nil
}

// GetOrder returns the `Authorization` header of `GET <url>/orders/<id>`.
func GetOrder(secretKey, base, id string, now time.Time) (string, error) {
	ev, err := nip98.Build(secretKey, nip98.Request{URL: OrderURL(base, id), Method: http.MethodGet}, now)
	if err != nil {
		return "", err
	}
	return nip98.Authorization(&ev), nil
}

// Authenticate is the provider's check of a request's `Authorization` header (NIP-98; a POST's payload over body).
// It returns the ordering key; a failure is answered `401`.
func Authenticate(authorization, url, method string, body []byte, now time.Time) (string, error) {
	ev, err := nip98.ParseAuthorization(authorization)
	if err != nil {
		return "", err
	}
	return nip98.Verify(&ev, nip98.Request{URL: url, Method: method, Body: body}, now)
}

// EventID returns the NIP-98 event id of an `Authorization` header: a provider remembers each id it answered and
// answers a repeat with the same response.
func EventID(authorization string) (string, error) {
	ev, err := nip98.ParseAuthorization(authorization)
	return ev.ID, err
}
