//go:build darwin || linux

package textcheck

import (
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
)

// The C interface of ONNX Runtime is a table of functions that only ever
// grows at its end, so these places are the same in every version
// (struct OrtApi in onnxruntime_c_api.h).
const (
	apiVersion = 23 // the first that has what the model needs

	fnGetErrorMessage        = 2
	fnCreateEnv              = 3
	fnCreateSessionFromArray = 8
	fnRun                    = 9
	fnCreateSessionOptions   = 10
	fnDisableMemPattern      = 17
	fnDisableCPUMemArena     = 19
	fnSetIntraOpNumThreads   = 24
	fnCreateTensor           = 49
	fnGetTensorData          = 51
	fnCreateCPUMemoryInfo    = 69
	fnReleaseStatus          = 93
	fnReleaseValue           = 96

	typeInt64    = 7
	logErrors    = 3
	modelThreads = 4
)

type session struct {
	table        *[128]uintptr
	message      func(uintptr) string
	run          func(s, options uintptr, inNames, in unsafe.Pointer, nIn uintptr, outNames unsafe.Pointer, nOut uintptr, out unsafe.Pointer) uintptr
	tensor       func(info uintptr, data unsafe.Pointer, size uintptr, shape unsafe.Pointer, dims uintptr, kind int32, out unsafe.Pointer) uintptr
	data         func(value uintptr, out unsafe.Pointer) uintptr
	releaseValue func(uintptr)
	releaseState func(uintptr)
	handle, info uintptr
}

func (s *session) check(what string, status uintptr) error {
	if status == 0 {
		return nil
	}
	defer s.releaseState(status)
	return fmt.Errorf("ONNX Runtime: %s: %s", what, s.message(status))
}

func newSession(library string, model []byte) (*session, error) {
	lib, err := purego.Dlopen(library, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("cannot load ONNX Runtime: %w", err)
	}
	base, err := purego.Dlsym(lib, "OrtGetApiBase")
	if err != nil {
		return nil, fmt.Errorf("%s is not ONNX Runtime: %w", library, err)
	}
	var getBase func() *[2]uintptr
	purego.RegisterFunc(&getBase, base)
	var getAPI func(uint32) *[128]uintptr
	purego.RegisterFunc(&getAPI, getBase()[0])
	s := &session{table: getAPI(apiVersion)}
	if s.table == nil {
		return nil, errors.New("this ONNX Runtime is too old, see docs/TEXTCHECK.md")
	}
	bind := func(f any, i int) { purego.RegisterFunc(f, s.table[i]) }
	bind(&s.message, fnGetErrorMessage)
	bind(&s.releaseState, fnReleaseStatus)
	bind(&s.releaseValue, fnReleaseValue)
	bind(&s.run, fnRun)
	bind(&s.tensor, fnCreateTensor)
	bind(&s.data, fnGetTensorData)

	var (
		createEnv     func(level int32, name string, out unsafe.Pointer) uintptr
		createOptions func(out unsafe.Pointer) uintptr
		noArena       func(options uintptr) uintptr
		noPattern     func(options uintptr) uintptr
		setThreads    func(options uintptr, n int32) uintptr
		createInfo    func(allocator, memory int32, out unsafe.Pointer) uintptr
		create        func(env uintptr, model unsafe.Pointer, size, options uintptr, out unsafe.Pointer) uintptr
	)
	bind(&createEnv, fnCreateEnv)
	bind(&createOptions, fnCreateSessionOptions)
	bind(&noArena, fnDisableCPUMemArena)
	bind(&noPattern, fnDisableMemPattern)
	bind(&setThreads, fnSetIntraOpNumThreads)
	bind(&createInfo, fnCreateCPUMemoryInfo)
	bind(&create, fnCreateSessionFromArray)

	// Pinned: the library writes to these addresses.
	var pin runtime.Pinner
	defer pin.Unpin()
	h := new(struct{ env, options, info, session uintptr })
	pin.Pin(h)
	pin.Pin(&model[0])
	for _, step := range []struct {
		what string
		do   func() uintptr
	}{
		{"start", func() uintptr { return createEnv(logErrors, "thrianta", unsafe.Pointer(&h.env)) }},
		{"options", func() uintptr { return createOptions(unsafe.Pointer(&h.options)) }},
		// Less memory, for hardly any time.
		{"arena", func() uintptr { return noArena(h.options) }},
		{"memory pattern", func() uintptr { return noPattern(h.options) }},
		{"threads", func() uintptr { return setThreads(h.options, int32(min(modelThreads, runtime.NumCPU()))) }},
		{"memory", func() uintptr { return createInfo(0, 0, unsafe.Pointer(&h.info)) }},
		{"load the model", func() uintptr {
			return create(h.env, unsafe.Pointer(&model[0]), uintptr(len(model)), h.options, unsafe.Pointer(&h.session))
		}},
	} {
		if err := s.check(step.what, step.do()); err != nil {
			return nil, err
		}
	}
	s.handle, s.info = h.session, h.info
	return s, nil // ponytail: lives as long as the program, so nothing is released
}

// score returns how likely the tokens are an attack, from 0 to 1.
func (s *session) score(ids []int64) (float64, error) {
	var pin runtime.Pinner
	defer pin.Unpin()
	mask := make([]int64, len(ids))
	for i := range mask {
		mask[i] = 1
	}
	c := &struct {
		shape    [2]int64
		inNames  [2]*byte
		in       [2]uintptr
		outNames [1]*byte
		out      [1]uintptr
		logits   *[2]float32
	}{shape: [2]int64{1, int64(len(ids))}, inNames: [2]*byte{cString("input_ids"), cString("attention_mask")}, outNames: [1]*byte{cString("logits")}}
	for _, p := range []any{c, &ids[0], &mask[0], c.inNames[0], c.inNames[1], c.outNames[0]} {
		pin.Pin(p)
	}
	defer func() {
		for _, v := range []uintptr{c.in[0], c.in[1], c.out[0]} {
			if v != 0 {
				s.releaseValue(v)
			}
		}
	}()
	for i, data := range [][]int64{ids, mask} {
		if err := s.check("input", s.tensor(s.info, unsafe.Pointer(&data[0]), uintptr(len(data)*8), unsafe.Pointer(&c.shape), 2, typeInt64, unsafe.Pointer(&c.in[i]))); err != nil {
			return 0, err
		}
	}
	if err := s.check("run", s.run(s.handle, 0, unsafe.Pointer(&c.inNames), unsafe.Pointer(&c.in), 2, unsafe.Pointer(&c.outNames), 1, unsafe.Pointer(&c.out))); err != nil {
		return 0, err
	}
	if err := s.check("result", s.data(c.out[0], unsafe.Pointer(&c.logits))); err != nil {
		return 0, err
	}
	p := 1 / (1 + math.Exp(float64(c.logits[0]-c.logits[1])))
	if math.IsNaN(p) {
		return 0, errors.New("the model returned no number")
	}
	return p, nil
}

// alone waits until no other process uses the model, which needs 800 MB. The
// lock ends with the process.
func alone(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }

func cString(s string) *byte { return &append([]byte(s), 0)[0] }
