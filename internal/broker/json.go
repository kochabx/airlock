package broker

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// PreserveJSONNumbers keeps JSON number tokens exact when decoding generic
// response data for redaction, storage, or JSON Pointer lookup.
var PreserveJSONNumbers = json.WithUnmarshalers(json.UnmarshalFromFunc(func(dec *jsontext.Decoder, out *any) error {
	if dec.PeekKind() != '0' {
		return errors.ErrUnsupported
	}
	number, err := dec.ReadValue()
	if err == nil {
		*out = number.Clone()
	}
	return err
}))
