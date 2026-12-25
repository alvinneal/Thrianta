//go:build !darwin && !linux

package textcheck

import "errors"

type session struct{}

func newSession(string, []byte) (*session, error) {
	return nil, errors.New("the text check runs on Linux and macOS only")
}

func (*session) score([]int64) (float64, error) { return 0, errors.New("not available") }
