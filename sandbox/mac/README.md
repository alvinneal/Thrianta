`./build.sh DIR` builds `thrianta-vm`. `image.py` makes a system image from a tar file.
Test: `python3 image.py debian.tar system.img init=test/init`, then
`python3 test/run.py DIR/thrianta-vm KERNEL system.img`. The kernel must be an uncompressed ARM64 image with BPF LSM.
Design and open points: `../docs/MAC.md`.
`./engine.sh DIR` builds the engine for ARM in Docker. To test it, make the image with
`init=test/engine usr/bin/thrianta-sandbox=DIR/thrianta-sandbox usr/bin/thrianta-vm-tests=DIR/thrianta-vm-tests`.
All kernel tests: an image with `init=test/suite`, the same two programs and an `etc/hosts` that knows `localhost`, then
`python3 test/suite.py DIR/thrianta-vm KERNEL suite.img LOGS 1/4 2/4 3/4 4/4`.
The line to the app: an image with `init=test/channel`, the same two programs and that `etc/hosts`, then
`python3 test/channel.py DIR/thrianta-vm KERNEL channel.img`.
