#!/usr/bin/env bash
# unpack-fm7.sh — turn fm7 JSON files back into the photos/videos on disk.
#
# Handles every JSON format fm7.html reads or writes:
#   * full exports   {"version":2,"images":[{id,data,tags,rating,packId,...}],"packs":[...]}
#   * pack files     {"packVersion":1|2,"name":...,"images":[{data,tags}] | ["data:..."]}
#   * legacy packs   {"sampleImages":[...]}
#   * ui.json.js     window.__UI_ASSETS__ = {"sampleImages":[...]};
#   * encrypted      any of the above saved as .fm7enc (FM7ENC01 header,
#                    AES-256-GCM, PBKDF2-SHA256) — decrypted on the fly
#
# Each media item is a base64 data: URL; it is decoded into a file whose
# extension comes from its MIME type. Full exports are split into one
# folder per pack ("unpacked" for loose images). A manifest.tsv next to the
# files records tags and ratings.
#
# Usage: unpack-fm7.sh [-o OUTDIR] [-p PASSFILE] FILE.json|FILE.fm7enc ...
#   -o OUTDIR   where to write (default: ./fm7-unpacked)
#               each input gets its own subfolder named after the file (-2, -3... if repeated)
#   -p PASSFILE read the password for encrypted files from PASSFILE's first
#               line (otherwise $FM7_PASSWORD, otherwise you are prompted)
# Encrypted files need node, or else OpenSSL 3+ (used via a bash fallback).

set -euo pipefail

usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

outroot="./fm7-unpacked"
passfile=""
while getopts ":o:p:h" opt; do
    case $opt in
        o) outroot=$OPTARG ;;
        p) passfile=$OPTARG ;;
        h) usage 0 ;;
        *) usage 1 >&2 ;;
    esac
done
shift $((OPTIND - 1))
[[ $# -ge 1 ]] || usage 1 >&2

for tool in jq awk base64; do
    command -v "$tool" >/dev/null || { echo "error: '$tool' is required" >&2; exit 1; }
done

# jq program: emits one tab-separated line per item:
#   F <relpath> <base64>                         -> a file to write
#   M <relpath> <tags> <rating> <battles> <wins> <losses>  -> manifest row
#   S <index> <reason>                           -> skipped item
read -r -d '' JQ_PROG <<'JQ' || true
def slug: tostring | gsub("[^A-Za-z0-9._-]+"; "-") | gsub("^[-.]+|-+$"; "")
          | if . == "" then "untitled" else .[0:80] end;
def ext: ({"image/jpeg":"jpg","image/jpg":"jpg","image/pjpeg":"jpg",
           "image/svg+xml":"svg","image/x-icon":"ico","image/vnd.microsoft.icon":"ico",
           "video/quicktime":"mov","video/x-matroska":"mkv","video/x-msvideo":"avi",
           "video/mpeg":"mpg","video/3gpp":"3gp"}[.])
         // ((split("/")[1] // "bin") | gsub("[^A-Za-z0-9]"; "") | if . == "" then "bin" else . end);
def pad: tostring | ("00000" + .)[-5:];
def tsv: tostring | gsub("[\t\n\r]"; " ");

. as $root
| ( if has("packVersion") then
        [ (.images // [])[] | {dir: ($root.name // "pack" | slug), img: .} ]
    elif has("sampleImages") then
        [ .sampleImages[] | {dir: "samples", img: .} ]
    elif has("images") then
        ( [ ($root.packs // [])[] | select(.packId != null)
            | {key: (.packId | tostring), value: ((.name // .packId) | slug)} ] | from_entries ) as $pm
        | [ .images[]
            | {dir: (if (.packId? // null) == null then "unpacked"
                     else ($pm[.packId | tostring] // (.packId | slug)) end),
               img: .} ]
    else error("unrecognised fm7 JSON format (no images/packVersion/sampleImages)") end )
| to_entries[]
| .key as $i
| .value.dir as $dir
| (.value.img | if type == "string" then {data: .} else . end) as $o
| ($o.data // "" | if type == "string" then . else "" end) as $u
| ($u | index(",")) as $comma
| if ($u | startswith("data:")) and $comma != null and ($u[0:$comma] | endswith(";base64")) then
      ($u[5:$comma] | split(";")[0] | ascii_downcase) as $mime
    | "\($dir)/\($i + 1 | pad).\($mime | ext)" as $path
    | "F\t\($path)\t\($u[$comma + 1:])",
      "M\t\($path)\t\(($o.tags // []) | map(tsv) | join(","))\t\($o.rating // "" | tsv)\t\($o.battles // "" | tsv)\t\($o.wins // "" | tsv)\t\($o.losses // "" | tsv)"
  else
      "S\t\($i + 1)\t\(if $u == "" then "no data" else "not a base64 data: URL (" + ($u[0:40] | tsv) + ")" end)"
  end
JQ

# Node program that decrypts an .fm7enc file to stdout, mirroring FM7ENC in
# fm7.html. Password comes from $FM7_PW. Each chunk is authenticated before
# any of its plaintext is written. Args: FILE [check]; "check" only verifies
# the first chunk. Exit 2 = wrong password, 3 = corrupt/truncated.
read -r -d '' NODE_DEC <<'JS' || true
const fs = require('fs'), crypto = require('crypto');
const [file, mode] = process.argv.slice(1);
const fail = (code, msg) => { process.stderr.write('  ' + msg + '\n'); process.exit(code); };
const fd = fs.openSync(file, 'r'), size = fs.fstatSync(fd).size, HEADER_LEN = 40;
const read = (pos, len) => { const b = Buffer.alloc(len); let n = 0;
    while (n < len) { const r = fs.readSync(fd, b, n, len - n, pos + n); if (!r) break; n += r; }
    if (n !== len) fail(3, 'encrypted file is truncated or corrupt'); return b; };
if (size < HEADER_LEN) fail(3, 'encrypted file is truncated or corrupt');
const header = read(0, HEADER_LEN);
if (header.toString('latin1', 0, 8) !== 'FM7ENC01') fail(3, 'not an fm7 encrypted file');
const salt = header.subarray(8, 24), iterations = header.readUInt32BE(24),
      chunkSize = header.readUInt32BE(28), prefix = header.subarray(32, 40);
const key = crypto.pbkdf2Sync(Buffer.from(process.env.FM7_PW || '', 'utf8'), salt, iterations, 32, 'sha256');
let offset = HEADER_LEN, i = 0;
for (; offset < size; i++) {
    if (offset + 4 > size) fail(3, 'encrypted file is truncated or corrupt');
    const len = read(offset, 4).readUInt32BE(0);
    if (len < 16 || len > chunkSize + 16 || offset + 4 + len > size) fail(3, 'encrypted file is truncated or corrupt');
    const ct = read(offset + 4, len);
    offset += 4 + len;
    const iv = Buffer.alloc(12); prefix.copy(iv, 0); iv.writeUInt32BE(i, 8);
    const aad = Buffer.alloc(HEADER_LEN + 5); header.copy(aad, 0);
    aad.writeUInt32BE(i, HEADER_LEN); aad[HEADER_LEN + 4] = offset === size ? 1 : 0;
    let plain;
    try {
        const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
        d.setAAD(aad); d.setAuthTag(ct.subarray(len - 16));
        plain = Buffer.concat([d.update(ct.subarray(0, len - 16)), d.final()]);
    } catch {
        if (i === 0) fail(2, 'wrong password');
        fail(3, 'encrypted file is corrupt or has been tampered with');
    }
    if (mode === 'check') process.exit(0);
    for (let n = 0; n < plain.length; ) n += fs.writeSync(1, plain, n);
}
if (i === 0) fail(3, 'encrypted file is empty');
JS

# The same decryptor in bash + the openssl CLI, for when node isn't installed.
# `openssl enc` refuses AEAD ciphers, so AES-GCM is assembled by hand:
#   * key    = openssl kdf PBKDF2
#   * plain  = AES-256-CTR from counter block nonce||00000002 (GCM's keystream)
#   * tag    = GMAC over AAD||pad||C||pad, which is GCM's GHASH except for the
#              final length block; since GHASH is linear, the GCM tag is
#              GMAC xor ((Lgmac xor Lgcm) * H), H = AES_K(0^128), one GF(2^128)
#              multiply done in bash arithmetic.
# Plaintext only ever goes to stdout, after its chunk's tag has been checked;
# only ciphertext touches the temp dir. Caveat: the openssl CLI takes keys as
# arguments, so the derived key is briefly visible in `ps` to other local users.
hexof() { od -An -v -tx1 | tr -d ' \n'; }
hex2bin() { local h=$1 i; for ((i = 0; i < ${#h}; i += 2)); do printf "\\x${h:i:2}"; done; }
# GF(2^128) multiply in GCM's bit order. Args: 32-hex X, 32-hex Y. Prints 32-hex.
gf_mul() {
    local -i xh=16#${1:0:16} xl=16#${1:16:16} vh=16#${2:0:16} vl=16#${2:16:16} zh=0 zl=0 i b lsb
    local -i M=0x7FFFFFFFFFFFFFFF R=$(( 0xE1 << 56 ))
    for ((i = 0; i < 128; i++)); do
        if ((i < 64)); then b=$(( (xh >> (63 - i)) & 1 )); else b=$(( (xl >> (127 - i)) & 1 )); fi
        if ((b)); then zh=$((zh ^ vh)) zl=$((zl ^ vl)); fi
        lsb=$(( vl & 1 ))
        vl=$(( ((vl >> 1) & M) | ((vh & 1) << 63) ))
        vh=$(( (vh >> 1) & M ))
        if ((lsb)); then vh=$((vh ^ R)); fi
    done
    printf '%016x%016x' "$zh" "$zl"
}
dec_openssl() (
    file=$1 mode=${2:-}
    fail() { echo "  $2" >&2; exit "$1"; }
    tmp=$(umask 077 && mktemp -d) || fail 3 "cannot create temp dir"
    trap 'rm -rf -- "$tmp"' EXIT
    size=$(wc -c < "$file"); size=$((size))
    ((size >= 40)) || fail 3 "encrypted file is truncated or corrupt"
    header=$(head -c 40 -- "$file" | hexof)
    [[ ${header:0:16} == 464d37454e433031 ]] || fail 3 "not an fm7 encrypted file"
    salt=${header:16:32} iter=$((16#${header:48:8})) chunk=$((16#${header:56:8})) prefix=${header:64:16}
    key=$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexpass:$(printf %s "${FM7_PW:-}" | hexof)" \
          -kdfopt "hexsalt:$salt" -kdfopt "iter:$iter" PBKDF2 | tr -d ':\n' | tr A-F a-f)
    [[ ${#key} == 64 ]] || fail 3 "openssl could not derive the key"
    H=$(head -c 16 /dev/zero | openssl enc -aes-256-ecb -K "$key" -nopad | hexof)
    off=40 i=0
    while ((off < size)); do
        ((off + 4 <= size)) || fail 3 "encrypted file is truncated or corrupt"
        len=$((16#$(tail -c +$((off + 1)) -- "$file" | head -c 4 | hexof)))
        ((len >= 16 && len <= chunk + 16 && off + 4 + len <= size)) || fail 3 "encrypted file is truncated or corrupt"
        tail -c +$((off + 5)) -- "$file" | head -c "$len" > "$tmp/c"
        off=$((off + 4 + len))
        clen=$((len - 16)) cpad=$(( (16 - (len - 16) % 16) % 16 ))
        iv=$prefix$(printf '%08x' "$i")
        aad=$header$(printf '%08x%02x' "$i" $((off == size)))000000   # 45 bytes + pad to 48
        gmac=$( { hex2bin "$aad"; head -c "$clen" "$tmp/c"; head -c "$cpad" /dev/zero; } \
                | openssl mac -cipher AES-256-GCM -macopt "hexkey:$key" -macopt "hexiv:$iv" GMAC | tr A-F a-f)
        # Lgmac = (bits(AAD||pad||C||pad), 0); Lgcm = (bits(AAD)=360, bits(C)).
        fix=$(gf_mul "$(printf '%016x%016x' $(( (48 + clen + cpad) * 8 ^ 360 )) $((clen * 8)))" "$H")
        want=$(printf '%016x%016x' $(( 16#${gmac:0:16} ^ 16#${fix:0:16} )) $(( 16#${gmac:16:16} ^ 16#${fix:16:16} )))
        if [[ $want != "$(tail -c 16 "$tmp/c" | hexof)" ]]; then
            ((i == 0)) && fail 2 "wrong password"
            fail 3 "encrypted file is corrupt or has been tampered with"
        fi
        [[ $mode == check ]] && exit 0
        head -c "$clen" "$tmp/c" | openssl enc -d -aes-256-ctr -K "$key" -iv "${iv}00000002" -nopad \
            || fail 3 "openssl failed to decrypt"
        i=$((i + 1))
    done
    ((i > 0)) || fail 3 "encrypted file is empty"
)

have_openssl3() { [[ $(openssl version 2>/dev/null) =~ ^OpenSSL\ ([0-9]+) ]] && (( BASH_REMATCH[1] >= 3 )); }

# Decrypts with node if present (FM7_DECRYPTOR=openssl forces the fallback).
decrypt() {
    if [[ ${FM7_DECRYPTOR:-} != openssl ]] && command -v node >/dev/null; then
        node -e "$NODE_DEC" -- "$@"
    else
        dec_openssl "$@"
    fi
}

is_encrypted() { [[ $(head -c 8 -- "$1" 2>/dev/null) == FM7ENC01 ]]; }

# Finds a password that opens $1 and leaves it in $password. Tries the last
# one that worked first (so a batch of files sharing a password asks once),
# then -p / $FM7_PASSWORD, then prompts on the terminal (3 tries).
password=""
have_password=0
get_password() {
    local file=$1 try rc
    if (( have_password )); then
        FM7_PW=$password decrypt "$file" check 2>/dev/null && return 0
    fi
    if [[ -n $passfile ]]; then
        IFS= read -r password < "$passfile" || [[ -n $password ]] \
            || { echo "  error: cannot read password from '$passfile'" >&2; return 1; }
    elif [[ -n ${FM7_PASSWORD+x} ]]; then
        password=$FM7_PASSWORD
    else
        password=""
    fi
    if [[ -n $passfile || -n ${FM7_PASSWORD+x} ]]; then
        FM7_PW=$password decrypt "$file" check && { have_password=1; return 0; }
        return 1
    fi
    if ! { : < /dev/tty; } 2>/dev/null; then
        echo "  error: '$file' is encrypted; give a password with -p or \$FM7_PASSWORD" >&2; return 1
    fi
    for try in 1 2 3; do
        IFS= read -rs -p "  password for $(basename -- "$file"): " password < /dev/tty || return 1
        echo >&2
        FM7_PW=$password decrypt "$file" check; rc=$?
        (( rc == 0 )) && { have_password=1; return 0; }
        (( rc == 2 )) || return 1
    done
    return 1
}

mkdir -p -- "$outroot"
outroot=$(cd -- "$outroot" && pwd)
status=0
used=$'\n'   # newline-separated output folder names taken so far this run

for src in "$@"; do
    if [[ ! -f $src ]]; then
        echo "warning: '$src' not found, skipping" >&2; status=1; continue
    fi
    src=$(cd -- "$(dirname -- "$src")" && pwd)/$(basename -- "$src")  # absolute, since we cd below
    name=$(basename -- "$src"); name=${name%.fm7enc}; name=${name%.js}; name=${name%.json}
    # x.json, x.fm7enc and x.json.js would all land in x/ — number later ones.
    base=$name n=1
    while [[ $used == *$'\n'"$name"$'\n'* ]]; do n=$((n + 1)); name=$base-$n; done
    used+="$name"$'\n'
    dest="$outroot/$name"
    echo "==> $src -> $dest"

    # ui.json.js wraps the JSON in "window.__UI_ASSETS__ = ...;" — strip that.
    if is_encrypted "$src"; then
        if ! command -v node >/dev/null && ! have_openssl3; then
            echo "  error: '$src' is encrypted; decrypting needs node or OpenSSL 3+" >&2
            status=1; continue
        fi
        if ! get_password "$src"; then
            echo "  error: could not decrypt '$src', skipping" >&2
            status=1; continue
        fi
        export FM7_PW=$password
        reader=(decrypt "$src")
    elif [[ $src == *.js ]]; then
        reader=(sed -e '1s/^[^{]*//' -e '$s/;[[:space:]]*$//' -- "$src")
    else
        reader=(cat -- "$src")
    fi
    mkdir -p -- "$dest"

    # awk does the writing: it copes with multi-megabyte lines, which bash's
    # `read` does not. Paths are slugged by jq, so they are shell-safe, and
    # awk runs inside $dest so it only ever sees relative paths.
    if ! ( cd -- "$dest" && "${reader[@]}" | jq -r "$JQ_PROG" | awk -F'\t' '
        BEGIN { n = 0; skipped = 0; failed = 0
                print "file\ttags\trating\tbattles\twins\tlosses" > "manifest.tsv" }
        $1 == "F" {
            d = $2; sub(/\/[^\/]*$/, "", d)
            if (!(d in made)) { system("mkdir -p \"" d "\""); made[d] = 1 }
            cmd = "base64 -d > \"" $2 "\""
            printf "%s", $3 | cmd
            if (close(cmd) != 0) { print "  failed to decode " $2 > "/dev/stderr"; failed++ }
            else n++
            next
        }
        $1 == "M" { print $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7 >> "manifest.tsv"; next }
        $1 == "S" { print "  skipped item " $2 ": " $3 > "/dev/stderr"; skipped++; next }
        END {
            printf "  %d file(s) written", n
            if (skipped) printf ", %d skipped", skipped
            if (failed)  printf ", %d failed", failed
            print ""
            exit (failed ? 1 : 0)
        }' ); then
        echo "  error while unpacking '$src'" >&2
        status=1
    fi
done

exit "$status"
