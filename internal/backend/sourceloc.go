package backend

import (
	"bytes"
	"fmt"
	"strings"
)

// JSONNode holds verified 1-based line coordinates for a parsed JSON value.
type JSONNode struct {
	StartLine int
	Fields    map[string]JSONField
	Elements  []*JSONNode
}

// JSONField records the key and value start lines for one JSON object member.
type JSONField struct {
	Key       string
	KeyLine   int
	ValueLine int
	Value     *JSONNode
}

// LookupField finds an object field by exact name first, then case-insensitively.
func (n *JSONNode) LookupField(key string) (JSONField, bool) {
	if n == nil || len(n.Fields) == 0 {
		return JSONField{}, false
	}
	if f, ok := n.Fields[key]; ok {
		return f, true
	}
	for k, f := range n.Fields {
		if strings.EqualFold(k, key) {
			return f, true
		}
	}
	return JSONField{}, false
}

// FieldLine returns the verified 1-based key line for the first present field
// name, or 0 if none of the keys exist on this object.
func (n *JSONNode) FieldLine(keys ...string) int {
	for _, key := range keys {
		if f, ok := n.LookupField(key); ok && f.KeyLine > 0 {
			return f.KeyLine
		}
	}
	return 0
}

// RuleStartLine returns objectLine when it genuinely pinpoints a rule within a
// file (multi-rule document, object starting after line 1, or single-line
// file), or 0 when a single-rule multi-line file merely starts on line 1.
func RuleStartLine(objectLine int, multiRule bool, data []byte) int {
	if objectLine <= 0 {
		return 0
	}
	if multiRule || objectLine > 1 {
		return objectLine
	}
	if !bytes.ContainsRune(bytes.TrimSpace(data), '\n') {
		return 1
	}
	return 0
}

// ParseJSONLocations parses a JSON document and records 1-based line numbers
// for objects, array elements, and object members without external dependencies.
func ParseJSONLocations(data []byte) (*JSONNode, error) {
	return ParseJSONLocationsAtLine(data, 1)
}

// ParseJSONLocationsAtLine parses a JSON document whose first byte sits on
// baseLine (1-based), allowing accurate line tracking inside NDJSON files.
func ParseJSONLocationsAtLine(data []byte, baseLine int) (*JSONNode, error) {
	if baseLine < 1 {
		baseLine = 1
	}
	p := jsonLocParser{data: data, line: baseLine}
	p.skipWS()
	node, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, fmt.Errorf("unexpected trailing JSON token at line %d", p.line)
	}
	return node, nil
}

type jsonLocParser struct {
	data []byte
	pos  int
	line int
}

func (p *jsonLocParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r':
			p.pos++
		case '\n':
			p.pos++
			p.line++
		default:
			return
		}
	}
}

func (p *jsonLocParser) parseValue() (*JSONNode, error) {
	p.skipWS()
	if p.pos >= len(p.data) {
		return nil, fmt.Errorf("unexpected end of JSON at line %d", p.line)
	}
	switch p.data[p.pos] {
	case '{':
		return p.parseObject()
	case '[':
		return p.parseArray()
	case '"':
		start := p.line
		if _, err := p.parseString(); err != nil {
			return nil, err
		}
		return &JSONNode{StartLine: start}, nil
	default:
		return p.parsePrimitive()
	}
}

func (p *jsonLocParser) parseObject() (*JSONNode, error) {
	node := &JSONNode{StartLine: p.line, Fields: make(map[string]JSONField)}
	p.pos++ // '{'
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return node, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, fmt.Errorf("expected object key at line %d", p.line)
		}
		keyLine := p.line
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, fmt.Errorf("expected ':' after key %q at line %d", key, p.line)
		}
		p.pos++
		p.skipWS()
		valLine := p.line
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		node.Fields[key] = JSONField{
			Key:       key,
			KeyLine:   keyLine,
			ValueLine: valLine,
			Value:     val,
		}
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, fmt.Errorf("unterminated object at line %d", p.line)
		}
		if p.data[p.pos] == '}' {
			p.pos++
			return node, nil
		}
		if p.data[p.pos] != ',' {
			return nil, fmt.Errorf("expected ',' or '}' at line %d", p.line)
		}
		p.pos++
	}
}

func (p *jsonLocParser) parseArray() (*JSONNode, error) {
	node := &JSONNode{StartLine: p.line}
	p.pos++ // '['
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return node, nil
	}
	for {
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		node.Elements = append(node.Elements, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, fmt.Errorf("unterminated array at line %d", p.line)
		}
		if p.data[p.pos] == ']' {
			p.pos++
			return node, nil
		}
		if p.data[p.pos] != ',' {
			return nil, fmt.Errorf("expected ',' or ']' at line %d", p.line)
		}
		p.pos++
	}
}

func (p *jsonLocParser) parseString() (string, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", fmt.Errorf("expected string at line %d", p.line)
	}
	p.pos++
	var b strings.Builder
	for p.pos < len(p.data) {
		ch := p.data[p.pos]
		p.pos++
		if ch == '"' {
			return b.String(), nil
		}
		if ch == '\\' {
			if p.pos >= len(p.data) {
				return "", fmt.Errorf("unterminated escape at line %d", p.line)
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				if p.pos+4 > len(p.data) {
					return "", fmt.Errorf("short unicode escape at line %d", p.line)
				}
				var r rune
				for _, h := range p.data[p.pos : p.pos+4] {
					r <<= 4
					switch {
					case h >= '0' && h <= '9':
						r |= rune(h - '0')
					case h >= 'a' && h <= 'f':
						r |= rune(h-'a') + 10
					case h >= 'A' && h <= 'F':
						r |= rune(h-'A') + 10
					default:
						return "", fmt.Errorf("invalid unicode escape at line %d", p.line)
					}
				}
				p.pos += 4
				b.WriteRune(r)
			default:
				return "", fmt.Errorf("invalid escape at line %d", p.line)
			}
			continue
		}
		if ch == '\n' {
			p.line++
		}
		b.WriteByte(ch)
	}
	return "", fmt.Errorf("unterminated string at line %d", p.line)
}

func (p *jsonLocParser) parsePrimitive() (*JSONNode, error) {
	start := p.line
	begin := p.pos
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r', '\n', ',', '}', ']':
			if p.pos == begin {
				return nil, fmt.Errorf("unexpected token at line %d", p.line)
			}
			return &JSONNode{StartLine: start}, nil
		default:
			p.pos++
		}
	}
	if p.pos == begin {
		return nil, fmt.Errorf("unexpected end of JSON at line %d", p.line)
	}
	return &JSONNode{StartLine: start}, nil
}
