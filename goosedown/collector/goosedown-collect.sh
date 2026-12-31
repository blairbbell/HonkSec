#!/bin/bash
# ==================================================================================================
# goosedown-collect.sh - GooseDown fixed, read-only collector for a Docker host
# --------------------------------------------------------------------------------------------------
# What / why:
#   Gathers exactly the facts GooseDown needs, and nothing else:
#   Round 1 (attachment and VPN health):
#     * for every container: name, id, network mode, state, health, pid, start time, and the
#       Compose project/service labels (used to resolve "service:<name>" network modes);
#     * for every running container: the network namespace it runs in, and which tunnel
#       interfaces (tunN, wgN, tailscaleN, ztN; the always-present tunl0 is ignored) exist there.
#   Round 2 (direct egress, kill switch, proxy clients):
#     * A: the IPv4/IPv6 addresses of every running container (from its own namespace), so
#       connections can be attributed to a container or VPN group;
#     * F: the host connection-tracking table (metadata only: original-direction source and
#       destination, protocol, destination port, answered or not);
#     * W/R: the IPv4 and IPv6 filter rules inside each running container's network namespace,
#       read from BOTH iptables backends (legacy and nf_tables), because the default "iptables"
#       command may be the unused backend and show an empty ACCEPT policy;
#     * P: for proxy settings only (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, upper or lower case),
#       the proxy target host and port. User names, passwords, paths and every other
#       environment variable are dropped on the host and never printed.
#
# How it is meant to run:
#   On the Docker host, ideally through an SSH key restricted to this one command
#   (command="/path/goosedown-collect.sh",restrict). It takes no arguments and ignores anything a
#   client sends, so a caller cannot make it run something else. Installing it or a restricted
#   key is a separate, approved deployment step.
#
# Output (plain text, one record per line, always ending with "#END"):
#   #GOOSEDOWN-COLLECT v2
#   #COLLECTED <epoch seconds>
#   #DOCKER ok | error <short reason>
#   #COUNT <number of container records that follow>
#   C <json object>                          one per container
#   N <name> <netns inode|-> <tunnel interfaces|-|?>
#   A <name> <ipv4 csv|-> <ipv6 csv|->       "-" none, "?" could not read
#   #CONNTRACK readable <n> | unreadable | absent
#   F <conntrack line>                       only when readable
#   W <name> <family v4|v6> <backend legacy|nft> ok|unavailable
#   R <name> <family> <backend> <iptables -S line>
#   #PROXY ok | unreadable
#   P <name> <VAR> <host|-> <port|-|default|unset>
#   #END <number of container records>
#   A reader treats output without "#END", or with a count that does not match, as truncated.
#
# Safety:
#   Read-only. Runs only "docker ps", "docker inspect" (filtered on the host with jq),
#   "readlink", directory listings, "ip addr" and "iptables -S" through nsenter into a
#   container's network namespace, and reads /proc/net/nf_conntrack. Never starts, stops, or
#   changes a container, never changes firewall rules, and never uses docker exec.
# ==================================================================================================
set -u
# pipefail: a failing "docker inspect" in a pipeline must not be hidden by jq.
set -o pipefail
export LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

echo "#GOOSEDOWN-COLLECT v3"
echo "#COLLECTED $(date +%s)"

for tool in docker jq readlink; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "#DOCKER error missing-tool-$tool"
    echo "#COUNT 0"
    echo "#CONNTRACK unknown"
    echo "#END 0"
    exit 0
  fi
done

# List every container, running or stopped. A failure here (daemon down, permission denied)
# is reported as an error, never as an empty, healthy-looking list.
if ! ids_raw=$(docker ps -aq --no-trunc 2>/dev/null); then
  echo "#DOCKER error docker-ps-failed"
  echo "#COUNT 0"
  echo "#CONNTRACK unknown"
  echo "#END 0"
  exit 0
fi

records=""
if [ "$ids_raw" != "" ]; then
  # Filter on the host: only the listed fields are kept. Health is absent on containers
  # without a health check, hence the guarded lookup.
  # Retry a few times: a container that disappears between "docker ps" and "docker inspect"
  # makes inspect fail once, and the next attempt sees the current list.
  records=""
  inspect_ok=0
  for attempt in 1 2 3; do
    ids_raw=$(docker ps -aq --no-trunc 2>/dev/null) || ids_raw=""
    if [ -z "$ids_raw" ]; then inspect_ok=1; break; fi
    if records=$(docker inspect $ids_raw 2>/dev/null | jq -c '.[] | {
      name: (.Name | ltrimstr("/")),
      id: .Id,
      mode: (.HostConfig.NetworkMode // ""),
      status: (.State.Status // "unknown"),
      running: (.State.Running // false),
      restarting: (.State.Restarting // false),
      health: (if (.State | has("Health")) then (.State.Health.Status // null) else null end),
      pid: (.State.Pid // 0),
      started_at: (.State.StartedAt // ""),
      finished_at: (.State.FinishedAt // ""),
      compose_project: ((.Config.Labels // {})["com.docker.compose.project"] // null),
      compose_service: ((.Config.Labels // {})["com.docker.compose.service"] // null)
    }'); then
      inspect_ok=1
      break
    fi
    sleep 1
  done
  if [ "$inspect_ok" != 1 ]; then
    echo "#DOCKER error docker-inspect-failed"
    echo "#COUNT 0"
    echo "#CONNTRACK unknown"
    echo "#END 0"
    exit 0
  fi
fi

# Proxy settings: keep only the variable name and the target host:port. The URL is parsed on
# the host; credentials (anything before "@") and paths are discarded before printing.
# Bracket classes [[:...:]] are avoided; literal brackets are written as escaped \[ and \].
proxy_lines=""
proxy_status="ok"
if [ "$ids_raw" != "" ]; then
  proxy_lines=""
  for attempt in 1 2 3; do
   if proxy_lines=$(docker inspect $ids_raw 2>/dev/null | jq -r '.[] | (.Name | ltrimstr("/")) as $n
    | (.Config.Env // [])[] | select(test("^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)="; "i"))
    | capture("^(?<k>[^=]*)=(?<v>.*)$") | (.k | ascii_upcase) as $key | .v as $v
    | ($v | sub("^[A-Za-z][A-Za-z0-9+.-]*://"; "") | sub("^[^@/]*@"; "") | sub("[/?#].*$"; "")) as $hp
    | if $v == "" then "P \($n) \($key) - unset"
      elif ($hp | test("^\\[[0-9A-Fa-f:.]+\\]:[0-9]+$")) then
        ($hp | capture("^\\[(?<h>[^\\]]+)\\]:(?<p>[0-9]+)$")) | "P \($n) \($key) \(.h) \(.p)"
      elif ($hp | test("^[A-Za-z0-9_.-]+:[0-9]+$")) then
        ($hp | capture("^(?<h>[^:]+):(?<p>[0-9]+)$")) | "P \($n) \($key) \(.h) \(.p)"
      elif ($hp | test("^[A-Za-z0-9_.-]+$")) then "P \($n) \($key) \($hp) default"
      else "P \($n) \($key) - -" end' 2>/dev/null); then
      proxy_status="ok"
      break
    else
      proxy_lines=""
      proxy_status="unreadable"
    fi
    sleep 1
  done
fi

echo "#DOCKER ok"

count=0
netns_lines=""
addr_lines=""
fw_lines=""
running_list=""
have_nsenter=0
command -v nsenter >/dev/null 2>&1 && have_nsenter=1
if [ -n "$records" ]; then
  while IFS= read -r rec; do
    [ -z "$rec" ] && continue
    echo "C $rec"
    count=$((count + 1))
    # Namespace facts only make sense for a running container with a live pid.
    running=$(printf '%s' "$rec" | jq -r '.running')
    pid=$(printf '%s' "$rec" | jq -r '.pid')
    name=$(printf '%s' "$rec" | jq -r '.name')
    case "$name" in *[[:space:]]*) continue ;; esac
    if [ "$running" = "true" ] && [ "$pid" -gt 0 ] 2>/dev/null; then
      running_list="$running_list$name $pid"$'\n'
      inode=$(readlink "/proc/$pid/ns/net" 2>/dev/null || true)
      netdir="/proc/$pid/root/sys/class/net"
      if [ -d "$netdir" ] && [ -r "$netdir" ]; then
        # Every interface name is reported; the sensor compares them with the policy's
        # tunnel_interfaces, so tunnel names of any form are recognised.
        ifaces=$(ls -1 "$netdir" 2>/dev/null | grep -v '^tunl0$' | paste -sd, -)
        [ -z "$ifaces" ] && ifaces="-"
      else
        ifaces="?"   # could not look: permission denied or the process just exited
      fi
      [ -z "$inode" ] && inode="-"
      netns_lines="$netns_lines""N $name $inode $ifaces"$'\n'

      # Addresses inside the container's own namespace (works for shared-network dependents too).
      if [ "$have_nsenter" = 1 ] && command -v ip >/dev/null 2>&1; then
        if a4=$(nsenter -t "$pid" -n ip -o -4 addr show 2>/dev/null); then
          v4=$(printf '%s\n' "$a4" | awk '$2 != "lo" {split($4, a, "/"); print a[1]}' | sort -u | paste -sd, -)
          [ -z "$v4" ] && v4="-"
        else
          v4="?"
        fi
        if a6=$(nsenter -t "$pid" -n ip -o -6 addr show scope global 2>/dev/null); then
          v6=$(printf '%s\n' "$a6" | awk '{split($4, a, "/"); print a[1]}' | sort -u | paste -sd, -)
          [ -z "$v6" ] && v6="-"
        else
          v6="?"
        fi
      else
        v4="?"
        v6="?"
      fi
      addr_lines="$addr_lines""A $name $v4 $v6"$'\n'
    fi
  done <<< "$records"
fi

echo "#COUNT $count"
[ -n "$netns_lines" ] && printf '%s' "$netns_lines"
[ -n "$addr_lines" ] && printf '%s' "$addr_lines"

# Network drivers per running container (D records). Containers on macvlan or ipvlan
# networks do not pass through the host connection table, so the sensor reports their
# direct egress as "couldn't check" instead of "none seen". Only driver names are kept.
if [ -n "$running_list" ]; then
  drivers_by_net=""
  if net_ids=$(docker network ls -q --no-trunc 2>/dev/null) && [ -n "$net_ids" ]; then
    drivers_by_net=$(docker network inspect $net_ids 2>/dev/null | jq -r '.[] | "\(.Name)\t\(.Driver)"' 2>/dev/null) || drivers_by_net=""
  fi
  while read -r name pid; do
    [ -z "$name" ] && continue
    mode=$(printf '%s
' "$records" | jq -r --arg n "$name" 'select(.name == $n) | .mode' 2>/dev/null | head -n 1)
    case "$mode" in
      host|none) echo "D $name $mode"; continue ;;
      container:*|service:*)
        # Shares another container's network namespace, so that container's drivers apply.
        # Reported as "shared"; the namespace owner is checked on its own.
        echo "D $name shared"; continue ;;
    esac
    nets=$(docker inspect "$name" 2>/dev/null | jq -r '.[0].NetworkSettings.Networks // {} | keys[]' 2>/dev/null) || nets="?"
    if [ "$nets" = "?" ] || [ -z "$drivers_by_net" ]; then
      echo "D $name ?"
      continue
    fi
    ds=""
    bad=0
    for net in $nets; do
      d=$(printf '%s
' "$drivers_by_net" | awk -F '	' -v n="$net" '$1 == n {print $2; exit}')
      if [ -z "$d" ]; then bad=1; fi
      ds="${ds:+$ds,}$d"
    done
    if [ "$bad" = 1 ] || [ -z "$ds" ]; then echo "D $name ?"; else echo "D $name $ds"; fi
  done <<< "$running_list"
fi

# Connection tracking (metadata only).
if [ -e /proc/net/nf_conntrack ]; then
  if ct=$(cat /proc/net/nf_conntrack 2>/dev/null); then
    n=$(printf '%s' "$ct" | grep -c .)
    echo "#CONNTRACK readable $n"
    [ -n "$ct" ] && printf '%s\n' "$ct" | sed '/^$/d; s/^/F /'
  else
    echo "#CONNTRACK unreadable"
  fi
else
  echo "#CONNTRACK absent"
fi

# Firewall rules per running container namespace, both families and both backends.
while read -r name pid; do
  [ -z "$name" ] && continue
  for fam in v4 v6; do
    for be in legacy nft; do
      if [ "$fam" = v4 ]; then cmd="iptables-$be"; else cmd="ip6tables-$be"; fi
      if [ "$have_nsenter" = 1 ] && command -v "$cmd" >/dev/null 2>&1 && out=$(nsenter -t "$pid" -n "$cmd" -S 2>/dev/null); then
        fw_lines="$fw_lines""W $name $fam $be ok"$'\n'
        while IFS= read -r rule; do
          [ -z "$rule" ] && continue
          case "$rule" in \#*) continue ;; esac   # skip backend warnings
          fw_lines="$fw_lines""R $name $fam $be $rule"$'\n'
        done <<< "$out"
      else
        fw_lines="$fw_lines""W $name $fam $be unavailable"$'\n'
      fi
    done
  done
done <<< "$running_list"
[ -n "$fw_lines" ] && printf '%s' "$fw_lines"

echo "#PROXY $proxy_status"
[ -n "$proxy_lines" ] && printf '%s\n' "$proxy_lines"

echo "#END $count"
exit 0
