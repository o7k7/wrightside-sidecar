package transport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const (
	// fingerprintDecodeLimit is the largest first message whose text is
	// extracted before hashing. A larger one (it carries an image) is
	// hashed as raw bytes instead of being scanned a second time.
	fingerprintDecodeLimit = 256 << 10
	// fingerprintHashLimit bounds how much of the message goes into the
	// hash; its full length goes in too.
	fingerprintHashLimit = 64 << 10
)

// ConversationFingerprint identifies the conversation a request belongs
// to by its first user message. An agent sends the whole conversation
// again on every turn, so that message is the same in every request of
// one conversation and different between conversations, which lets
// requests be grouped into sessions when the client sends no session
// header.
//
// Only the start of the body is read: decoding stops at the first user
// message, so the cost does not grow with the length of the conversation.
// ok is false when the body has no user message (not a chat request, or
// not JSON).
//
// Two things to know about what it can't tell apart or keep together: two
// conversations that open with the same message from the same caller get
// the same fingerprint, and a client that drops its oldest messages to
// save context changes the fingerprint when it does.
func ConversationFingerprint(body []byte) (fp string, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", false
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return "", false
		}
		switch key, _ := kt.(string); key {
		case "messages", "input":
			t, err := dec.Token()
			if err != nil {
				return "", false
			}
			switch v := t.(type) {
			case string: // Responses API: "input": "the user's text"
				if key == "input" {
					return fingerprintOf("", v), true
				}
			case json.Delim:
				if v != '[' {
					return "", false
				}
				if fp, found, ok := firstUserMessage(dec); !ok {
					return "", false
				} else if found {
					return fp, true
				}
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return "", false
			}
		}
	}
	return "", false
}

// firstUserMessage reads array elements up to the first one with role
// "user" and fingerprints its content. ok is false if the array could not
// be read to that point; found is false if it ended without a user turn.
func firstUserMessage(dec *json.Decoder) (fp string, found, ok bool) {
	for dec.More() {
		var m struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if err := dec.Decode(&m); err != nil {
			// An element of another type (a string in an embeddings
			// input) is skipped; anything else means the body is broken.
			var typeErr *json.UnmarshalTypeError
			if !errors.As(err, &typeErr) {
				return "", false, false
			}
			continue
		}
		if m.Role == "user" {
			text := ""
			if len(m.Content) <= fingerprintDecodeLimit {
				text = contentText(m.Content)
			}
			return fingerprintOf(string(m.Content), text), true, true
		}
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return "", false, false
	}
	return "", false, true
}

// fingerprintOf hashes a message's text when it has any, else its raw
// content. Text is preferred because it survives changes that don't alter
// what was said, such as a cache marker moving from one block to another
// between turns.
func fingerprintOf(raw, text string) string {
	kind, data := "t:", text
	if text == "" {
		kind, data = "r:", raw
	}
	h := sha256.New()
	h.Write([]byte(kind))
	h.Write([]byte(data[:min(len(data), fingerprintHashLimit)]))
	var n [8]byte
	for i, l := 0, len(data); i < 8; i, l = i+1, l>>8 {
		n[i] = byte(l)
	}
	h.Write(n[:])
	return hex.EncodeToString(h.Sum(nil)[:16])
}
