#!/usr/bin/env bash
# CAwere Guest Stealth Verification Script (Linux Guest)
set -u

SIGNATURES="qemu|bochs|bxpc|kvmkvmkvm|red hat|virtio|seabios|vmware|vbox"

check_val() {
    local label="$1"
    local val="$2"
    if echo "$val" | grep -qiE "$SIGNATURES"; then
        printf "[LEAK] %s -> %s\n" "$label" "$val"
    else
        printf "[OK]   %s -> %s\n" "$label" "$val"
    fi
}

echo "=== CAwere Linux Guest Stealth Audit ==="

for f in sys_vendor product_name product_serial board_vendor board_name bios_vendor bios_version; do
    p="/sys/class/dmi/id/$f"
    if [ -r "$p" ]; then
        check_val "DMI $f" "$(cat "$p")"
    fi
done

if grep -qE "\bhypervisor\b" /proc/cpuinfo; then
    echo "[LEAK] CPUID hypervisor flag is visible in /proc/cpuinfo"
else
    echo "[OK]   CPUID hypervisor flag hidden in /proc/cpuinfo"
fi

if [ -d /sys/block ]; then
    for dev in /sys/block/*; do
        [ -r "$dev/device/model" ] && check_val "Disk $(basename "$dev")" "$(cat "$dev/device/model")"
    done
fi

if [ -d /sys/class/net ]; then
    for nic in /sys/class/net/*; do
        name=$(basename "$nic")
        [ "$name" = "lo" ] && continue
        if [ -r "$nic/address" ]; then
            mac=$(cat "$nic/address")
            if [[ "$mac" == 52:54:00* ]]; then
                echo "[LEAK] NIC $name uses QEMU OUI 52:54:00 ($mac)"
            else
                echo "[OK]   NIC $name MAC -> $mac"
            fi
        fi
    done
fi
