#!/bin/bash
# The command line as a script uses it: two devices on this machine pair,
# send, serve and collect, with nothing but --json, files and exit statuses.
#   .github/scripts/cli-test.sh [path/to/delta-t]
set -u
B=$(realpath "${1:-./delta-t}")
W=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; wait; rm -rf "$W"' EXIT
fails=0

ok() { # ok TEXT COMMAND...
    local text=$1
    shift
    if "$@"; then echo "  [PASS] $text"; else echo "  [FAIL] $text"; fails=$((fails + 1)); fi
}
dt() { # dt HOME ARGUMENTS...
    local home=$W/$1
    shift
    HOME=$home timeout 60 "$B" "$@"
}
field() { # field FILE EVENT KEY: the value in the first such event
    grep "\"event\":\"$2\"" "$1" | sed -n "s/.*\"$3\":\"\{0,1\}\([^\",}]*\).*/\1/p;q"
}
await() { # await FILE EVENT KEY
    for _ in $(seq 300); do
        [ -n "$(field "$1" "$2" "$3" 2>/dev/null)" ] && break
        sleep 0.1
    done
    field "$1" "$2" "$3"
}
json() { python3 -c 'import json,sys; [json.loads(l) for l in open(sys.argv[1])]' "$1"; }

for d in a b; do
    mkdir -p "$W/$d"
    dt $d config/set nat_mode direct >/dev/null
    dt $d config/set download_dir "$W/$d/in" >/dev/null
done
dt a config/set port_base 41001 >/dev/null
dt b config/set port_base 41002 >/dev/null
head -c 300000 /dev/urandom >"$W/file.bin"
mkdir -p "$W/photos/2024"
echo one >"$W/photos/1.txt"
echo two >"$W/photos/2024/2.txt"

echo "-- one-time code"
(umask 077 && dt a transfer/code >"$W/code")
dt b --json recv --psk-file "$W/code" --timeout 30 >"$W/recv" 2>/dev/null &
await "$W/recv" ready port >/dev/null
dt a --quiet send "$W/file.bin" --to 127.0.0.1:41002 --psk-file - <"$W/code" >"$W/send" 2>&1
ok "send --quiet says nothing and ends with 0" test "$? $(wc -c <"$W/send")" = "0 0"
wait $!
ok "recv --json ends with 0" test $? = 0
ok "every line is JSON" json "$W/recv"
ok "it names the file, which is the same" cmp "$W/file.bin" "$(field "$W/recv" saved path)"
ok "and the last line says so" grep -q '"event":"end","ok":true,"exit":0}$' <(tail -n 1 "$W/recv")

echo "-- pairing"
pair() { # pair [mistake]: a invites, b joins; each script is told the other one's safety code
    mkfifo "$W/in.a" "$W/in.b"
    dt a --json contact/invite --name bob --timeout 30 --replace <"$W/in.a" >"$W/pair.a" 2>/dev/null &
    local pa=$!
    exec 7>"$W/in.a"
    await "$W/pair.a" code code >"$W/pcode"
    await "$W/pair.a" ready port >/dev/null
    dt b --json contact/join 127.0.0.1:41001 --name alice --psk-file "$W/pcode" --replace <"$W/in.b" >"$W/pair.b" 2>/dev/null &
    local pb=$!
    exec 8>"$W/in.b"
    local ca cb
    ca=$(await "$W/pair.a" safety code)
    cb=$(await "$W/pair.b" safety code)
    echo "${1:-$cb}" >&7
    echo "${1:-$ca}" >&8
    exec 7>&- 8>&-
    wait $pa
    sa=$?
    wait $pb
    sb=$?
    rm "$W/in.a" "$W/in.b"
}
pair "0000 0000 0000"
ok "another safety code: not saved, status 79" test "$sa $sb $(dt a --json contacts 2>/dev/null | grep -c '"contact"')" = "79 79 0"
pair y
ok "a plain yes is not enough for a script" test "$sa $sb" = "79 79"
pair
ok "the same safety code: paired" test "$sa $sb $(field "$W/pair.a" contact name) $(field "$W/pair.b" contact name)" = "0 0 bob alice"

echo "-- server"
HOME=$W/b "$B" --json serve >"$W/serve" 2>/dev/null & # not through dt: $! is to be the server
sv=$!
await "$W/serve" ready port >/dev/null
dt a send "$W/photos" --to bob >"$W/out" 2>&1
ok "a folder is accepted" test $? = 0
await "$W/serve" recv name >/dev/null
item=$(field <(dt b --json inbox 2>/dev/null) item name)
got=$(dt b --quiet release "alice/$item")
ok "released by its name, it is what was sent" diff -r "$W/photos" "$got"
dt b offer "$W/file.bin" --to alice >/dev/null
ok "an offer waits in the outbox" test "$(field <(dt b --json outbox 2>/dev/null) item name)" = file.bin
got=$(dt a --quiet recv --from bob 2>"$W/out")
ok "and is collected; --quiet prints where it is" cmp "$W/file.bin" "$got"
dt a --json recv --from bob >"$W/out" 2>/dev/null
ok "after that there is nothing" grep -q '"event":"nothing"' "$W/out"
kill -INT $sv
wait $sv
ok "Ctrl-C ends the server with 0" test $? = 0
ok "every line is JSON" json "$W/serve"
ok "the log is intact" dt b log/verify
sed -i '2s/size=/size=1/' "$W/b/.config/mpcp/transfers.log"
dt b log --verify >/dev/null 2>"$W/out"
ok "a changed line is found: status 79" test $? = 79

echo "-- errors"
status() { # status WANTED TEXT ARGUMENTS...
    local want=$1 text=$2 got
    shift 2
    dt a "$@" </dev/null >/dev/null 2>"$W/err"
    got=$?
    ok "$want: delta-t $*" test $got = "$want" -a -n "$(grep -F "$text" "$W/err")"
}
status 64 "delta-t: transfer/send: --to is needed" send /x
status 66 "delta-t: transfer/send: /x: No such file or directory" send /x --to bob
status 66 "errno 2 (ENOENT), MPCP_ERR_IO (-5), Delta-T.c:" send /x --to bob
status 67 "there is no contact called 'eve'" contact/remove eve
status 68 "resolve no.such.invalid" send "$W/file.bin" --to no.such.invalid
status 75 "no session with" send "$W/file.bin" --to bob --timeout 1
HOME=$W/a "$B" --json serve >"$W/serve2" 2>/dev/null &
sv=$!
await "$W/serve2" ready port >/dev/null
status 69 "Address already in use" serve
kill -INT $sv
wait $sv

echo "-- console"
printf 'cd contact\nlist\nuse config/set\nset key pad_traffic\nset value no\nrun\nconfig/show pad_traffic\n' >"$W/script"
ok "a file of commands" test "$(dt a console "$W/script" | tail -n 1)" = false
printf 'ls\nsend /x --to bob\nls\n' | dt a >/dev/null 2>"$W/err"
ok "stops at the first error, with its status" test "${PIPESTATUS[1]} $(grep -c 'stdin:2: stopped here' "$W/err")" = "66 1"

echo
[ $fails = 0 ] && echo "All passed" || echo "$fails FAILED"
[ $fails = 0 ]
