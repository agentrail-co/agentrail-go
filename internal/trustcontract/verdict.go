// Package trustcontract validates the receiver's checkpoint response.
package trustcontract

import (
	_ "embed"
	"encoding/json"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"
)

// verdict.json is the Argus OpenAPI checkpoint 200 response schema, with
// OpenAPI 3.0 nullable represented as a JSON Schema type union.
//
//go:embed verdict.json
var verdictJSON []byte

var verdictSchema = sync.OnceValues(func() (*jsonschema.Resolved, error) {
	var schema jsonschema.Schema
	if err := json.Unmarshal(verdictJSON, &schema); err != nil {
		return nil, err
	}
	return schema.Resolve(nil)
})

func Validate(body []byte) error {
	schema, err := verdictSchema()
	if err != nil {
		return err
	}
	var doc any
	if err = json.Unmarshal(body, &doc); err != nil {
		return err
	}
	return schema.Validate(doc)
}
