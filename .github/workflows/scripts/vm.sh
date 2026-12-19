#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# Boots a virtual machine on the kernel of a TrueNAS nightly, for vm.yml,
# and runs commands in it as root. Its files are in $RUNNER_TEMP/vm.
#   vm.sh fetch TRAIN     fetches the Debian image and the train's kernel
#   vm.sh boot            starts the machine and waits until root can log in
#   vm.sh provision       installs the tools and the kernel, then boots it
#   vm.sh copy            copies the tracked files to /root/tnlock in it
#   vm.sh run COMMAND...  runs a command in /root/tnlock as root
#   vm.sh emulate         powers the machine off and boots it again on a CPU
#                         that QEMU emulates, which has protection keys
#   vm.sh logs            prints the consoles and the kernel log
set -euo pipefail
W=${RUNNER_TEMP:?}/vm
# The console of the boot that this run of vm.sh waits for.
CONSOLE=$W/console.log
IMAGE=https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2
RELEASES=https://github.com/truenas/linux/releases/download
PORT=2222
SSH=(ssh -i "$W/key" -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
	-o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=30 -o ServerAliveCountMax=20)
mkdir -p "$W"

# Runs a command line in the machine as root.
vm() {
	"${SSH[@]}" root@127.0.0.1 "$@"
}

# Waits until root can log in to the machine on Linux $1, or on any kernel
# when $1 is empty. It tries $2 times, or 150 times without $2, with 2
# seconds between tries.
await() {
	local got
	for _ in $(seq "${2:-150}"); do
		if got=$(vm uname -r 2>/dev/null) && { [ -z "$1" ] || [ "$got" = "$1" ]; }; then
			echo "the machine runs Linux $got"
			return 0
		fi
		sleep 2
	done
	echo "::error::the machine did not come up${1:+ on Linux $1}"
	sudo tail -n 100 "$CONSOLE" || true
	return 1
}

# Starts the machine from its disk, with its console in the file $1 of $W.
# The other arguments choose QEMU's accelerator and CPU.
start() {
	local mib
	CONSOLE=$W/$1
	shift
	# The build needs much memory. The runner keeps 3 GiB for itself.
	mib=$(awk '/^MemTotal:/ { print int($2 / 1024) - 3072 }' /proc/meminfo)
	[ "$mib" -le 12288 ] || mib=12288
	# The machine boots from its disk. So its network card needs no boot ROM.
	sudo qemu-system-x86_64 -machine q35 "$@" -smp "$(nproc)" -m "$mib" \
		-drive "file=$W/disk.qcow2,if=virtio,format=qcow2,discard=unmap" \
		-drive "file=$W/seed.img,if=virtio,format=raw" \
		-netdev "user,id=net,hostfwd=tcp:127.0.0.1:$PORT-:22" \
		-device virtio-net-pci,netdev=net,romfile= \
		-display none -serial "file:$CONSOLE" -daemonize -pidfile "$W/qemu.pid"
}

fetch() {
	local train=$1 url deb debs
	# The train's name goes into a URL.
	case $train in
	master) ;;
	'' | *[!0-9]*)
		echo "::error::'$train' is not the name of a train"
		return 1
		;;
	esac
	if [ ! -f "$W/debian.qcow2" ]; then
		curl --fail -LSs --retry 3 -o "$W/debian.qcow2.part" "$IMAGE"
		mv "$W/debian.qcow2.part" "$W/debian.qcow2"
	fi
	# Each time a nightly is published, its files are replaced. So its
	# manifest names the files of the current one.
	url=$RELEASES/$train-nightly
	rm -rf "$W/kernel"
	mkdir "$W/kernel"
	cd "$W/kernel"
	curl --fail -LSs --retry 3 -O "$url/manifest.json"
	curl --fail -LSs --retry 3 -O "$url/SHA256SUMS"
	for deb in $(jq -r '.debs[]' manifest.json); do
		case $deb in
		*-dbg_*) ;;
		linux-image-*.deb) curl --fail -LSs --retry 3 -O "$url/$deb" ;;
		esac
	done
	sha256sum -c --ignore-missing SHA256SUMS
	debs=(linux-image-*.deb)
	if [ "${#debs[@]}" -ne 1 ] || [ ! -f "${debs[0]}" ]; then
		echo "::error::the $train nightly does not hold one kernel image"
		return 1
	fi
	jq -er .release manifest.json >release
	echo "Linux $(cat release), of the $train nightly"
}

boot() {
	rm -f "$W/key" "$W/key.pub"
	ssh-keygen -q -t ed25519 -N '' -f "$W/key"
	# disable_root: false lets root log in with the key.
	cat >"$W/user-data" <<EOF
#cloud-config
disable_root: false
ssh_authorized_keys:
  - $(cat "$W/key.pub")
EOF
	cloud-localds "$W/seed.img" "$W/user-data"
	qemu-img create -q -f qcow2 -F qcow2 -b "$W/debian.qcow2" "$W/disk.qcow2" 40G
	start console.log -accel kvm -cpu host
	await ""
}

provision() {
	local release debs
	release=$(cat "$W/kernel/release")
	debs=("$W"/kernel/linux-image-*.deb)
	vm 'cat >/root/linux-image.deb' <"${debs[0]}"
	vm sh -s <<'EOF'
set -eu
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait >/dev/null || true
# The timers that run apt after a boot would take the lock that the
# installs below need.
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer \
	unattended-upgrades.service 2>/dev/null || true
echo 'DPkg::Lock::Timeout "600";' >/etc/apt/apt.conf.d/99lock-timeout
apt-get update
apt-get install -y --no-install-recommends build-essential ca-certificates curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
	sh -s -- -y --profile minimal --default-toolchain none
/root/.cargo/bin/rustup toolchain install 1.100.0 --profile minimal --no-self-update
/root/.cargo/bin/rustup component add --toolchain 1.100.0 clippy rustfmt
apt-get install -y /root/linux-image.deb
# With the other kernels gone, the boot loader starts the TrueNAS one.
echo 'linux-base linux-base/removing-running-kernel boolean false' |
	debconf-set-selections
stock=$(dpkg-query -W -f '${Package}\n' 'linux-image-*' 'linux-headers-*' |
	grep -v truenas || true)
[ -z "$stock" ] || apt-get purge -y $stock
update-grub
EOF
	vm systemctl reboot || true
	await "$release"
}

copy() {
	git -C "$GITHUB_WORKSPACE" ls-files -z |
		tar -C "$GITHUB_WORKSPACE" --null -T - -cf - |
		vm 'rm -rf /root/tnlock && mkdir /root/tnlock &&
			tar -C /root/tnlock --no-same-owner -xf -'
}

run() {
	vm "cd /root/tnlock && export PATH=/root/.cargo/bin:\$PATH RUST_BACKTRACE=1 &&
		$(printf '%q ' "$@")"
}

# KVM gives the machine only what the runner's CPU has, which may be no
# protection keys. QEMU's own emulation of the CPU has keys on any runner.
# It runs the machine many times slower. So only the tests that need keys
# run on it.
emulate() {
	local pid
	pid=$(sudo cat "$W/qemu.pid")
	vm systemctl poweroff || true
	for _ in $(seq 60); do
		sudo kill -0 "$pid" 2>/dev/null || break
		sleep 2
	done
	if sudo kill -0 "$pid" 2>/dev/null; then
		echo "stopping QEMU, since the machine did not power off in 2 minutes"
		sudo kill "$pid"
		while sudo kill -0 "$pid" 2>/dev/null; do
			sleep 1
		done
	fi
	# Each of the machine's CPUs runs on a thread of the runner's own. It
	# boots many times slower. So it gets 15 minutes or more.
	start console-emulated.log -accel tcg,thread=multi -cpu max
	await "$(cat "$W/kernel/release")" 450
	if ! vm grep -qw ospke /proc/cpuinfo; then
		echo "::error::the emulated CPU has no protection keys"
		return 1
	fi
}

logs() {
	local console
	for console in "$W"/console*.log; do
		[ -e "$console" ] || continue
		echo "== the console, ${console##*/}"
		sudo tail -n 200 "$console" || true
	done
	echo "== the kernel log"
	vm 'dmesg | tail -n 200' || true
}

case ${1-} in
fetch) fetch "${2-}" ;;
boot) boot ;;
provision) provision ;;
copy) copy ;;
run)
	shift
	run "$@"
	;;
emulate) emulate ;;
logs) logs ;;
*)
	echo "usage: vm.sh fetch TRAIN | boot | provision | copy | run COMMAND... |" \
		"emulate | logs" >&2
	exit 2
	;;
esac
