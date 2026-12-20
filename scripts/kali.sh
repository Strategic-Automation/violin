#!/usr/bin/env bash
# Kali container exec helper for the Violin Hermes profile.
#
# NOTICE: Target-touching commands during an authorized engagement must be
# executed through Violin's registered guard tools (violin_exec, violin_exec_burst).
# Raw interactive terminal invocations bypass target scoping, recency gating,
# and cryptographic execution receipt logging.
#
# Usage:  kali <command> [args...]
#   Runs <command> inside the kali-pentest Docker container.
#   All args are passed through verbatim.
#
# Examples:
#   kali nmap -sV -p 80,443 target.com
#   kali ffuf -u https://target.com/FUZZ -w /usr/share/wordlists/dirb/common.txt
#   kali python3 -c "print('hello from kali')"
#   kali bash -c "which nmap && nmap --version"
#
# The container mounts /engagements -> ./engagements/ in the Violin repo,
# so evidence and output files written to /engagements/ are accessible
# from the host at <violin-repo-root>/engagements/.
#
# If the container isn't running, starts it automatically.

CONTAINER_NAME="${VIOLIN_KALI_CONTAINER:-kali-pentest}"

# Ensure container is running
if ! running=$(docker inspect -f '{{.State.Running}}' "$CONTAINER_NAME" 2>&1); then
  echo "Error: cannot inspect Docker container '$CONTAINER_NAME': $running" >&2
  exit 1
fi
if [ "$running" != "true" ]; then
  docker start "$CONTAINER_NAME" > /dev/null || exit 1
fi

# Execute the command inside the container
if [ $# -eq 0 ]; then
  echo "Usage: kali <command> [args...]"
  echo "Runs a command inside the kali-pentest Docker container."
  echo ""
  echo "Examples:"
  echo "  kali nmap -sV target.com"
  echo "  kali ffuf -u https://target.com/FUZZ -w /usr/share/wordlists/dirb/common.txt"
  echo "  kali bash                  # interactive shell (use pty mode)"
  exit 1
fi

docker exec -i "$CONTAINER_NAME" "$@"