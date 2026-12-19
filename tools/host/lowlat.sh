#!/usr/bin/env bash
set -euo pipefail
mode=${1:-status}
maxlat=${SW_IDLE_MAX_US:-20}
cpus=(/sys/devices/system/cpu/cpu[0-9]*)
put() { [ -w "$2" ] && echo "$1" > "$2" || true; }
case "$mode" in
  apply)
    for c in "${cpus[@]}"; do
      put performance "$c/cpufreq/scaling_governor"
      put performance "$c/cpufreq/energy_performance_preference"
      for s in "$c"/cpuidle/state*; do
        [ -e "$s/latency" ] || continue
        if [ "$(cat "$s/latency")" -gt "$maxlat" ]; then put 1 "$s/disable"; else put 0 "$s/disable"; fi
      done
    done
    for n in /sys/class/nvme/nvme*/power/pm_qos_latency_tolerance_us; do put 0 "$n"; done
    ;;
  revert)
    for c in "${cpus[@]}"; do
      put powersave "$c/cpufreq/scaling_governor"
      put balance_performance "$c/cpufreq/energy_performance_preference"
      for s in "$c"/cpuidle/state*; do put 0 "$s/disable"; done
    done
    for n in /sys/class/nvme/nvme*/power/pm_qos_latency_tolerance_us; do put 100000 "$n"; done
    ;;
  status) ;;
  *) echo "usage: $0 status|apply|revert" >&2; exit 2 ;;
esac
c=${cpus[0]}
echo "governor=$(cat $c/cpufreq/scaling_governor) epp=$(cat $c/cpufreq/energy_performance_preference 2>/dev/null || echo -)"
for s in "$c"/cpuidle/state*; do echo "idle $(cat $s/name) latency_us=$(cat $s/latency) disabled=$(cat $s/disable)"; done
for n in /sys/class/nvme/nvme*; do echo "$(basename $n) latency_tolerance_us=$(cat $n/power/pm_qos_latency_tolerance_us)"; done
