package telemetry

import (
	"encoding/json"
	"log"
	"os"
)

// maxEventsFileBytes is the size at which the events file is rotated: the
// current file becomes "<name>.1" (replacing any earlier one) and a new
// file is started, so the two together stay under twice this size.
var maxEventsFileBytes int64 = 32 << 20

// fileSink appends events to a local file, one JSON object per line (the
// same shape the control plane receives), so a sidecar running without a
// control plane still leaves a record that can be followed, filtered and
// kept. It is only ever used from the emitter's single background
// goroutine, never from the request path.
type fileSink struct {
	path string
	f    *os.File
	size int64
}

func newFileSink(path string) *fileSink {
	return &fileSink{path: path}
}

func (s *fileSink) open() error {
	// 0600: findings can quote tool arguments.
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	s.f, s.size = f, info.Size()
	return nil
}

func (s *fileSink) write(batch []Event) {
	if s.f == nil {
		if err := s.open(); err != nil {
			log.Printf("telemetry: events file: %v", err)
			return
		}
	}
	for _, e := range batch {
		line, err := json.Marshal(e)
		if err != nil {
			continue
		}
		line = append(line, '\n')
		if s.size+int64(len(line)) > maxEventsFileBytes && s.size > 0 {
			s.rotate()
			if s.f == nil {
				return
			}
		}
		n, err := s.f.Write(line)
		s.size += int64(n)
		if err != nil {
			log.Printf("telemetry: events file: %v", err)
			s.f.Close()
			s.f = nil
			return
		}
	}
}

func (s *fileSink) rotate() {
	s.f.Close()
	s.f = nil
	if err := os.Rename(s.path, s.path+".1"); err != nil {
		log.Printf("telemetry: events file rotation: %v", err)
	}
	if err := s.open(); err != nil {
		log.Printf("telemetry: events file: %v", err)
	}
}
