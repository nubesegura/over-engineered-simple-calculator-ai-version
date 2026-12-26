#!/usr/bin/env bash
# No account ids, no ARN values that carry an account (or an S3 bucket ARN), no e-mail addresses and no
# domain names in the versioned infrastructure, workflow, documentation and example files.
# Run from the repository root; no network, no AWS.
#
# Areas (all text files, binaries skipped, no extension filter): aws/cloudformation (templates, parameter
# files, samconfig.toml), .github/workflows, docs, azure and the file .env.example. Tool directories that are
# not versioned are never read.
#   id12   a 12-digit number not glued to digits or hex letters. Hex letters are not a boundary because
#          hashes hold long digit runs; a letter glued to the id (`acct123456789012`) is still caught
#          unless it is a-f.
#   arn    an `arn:<partition>:` value that carries a 12-digit account, or an S3 bucket ARN. The partition
#          is `aws`, `aws-*` or `${AWS::Partition}`. Patterns that contain the text `[0-9]{12}`
#          (AllowedPattern) are not values.
#   email  `name@host.tld`. Allowed: hosts example.com, example.org, example.net (and their subdomains) and
#          the reserved suffixes .invalid and .test.
#   host   a dotted host name that ends in a common top-level domain (com, net, org, io, cloud, ...), in any
#          letter case, in a URL or bare. Allowed: the public hosts of the allow-list `public_hosts` below
#          (cloud and code hosting, package index, schema and diagram sites) and the reserved example
#          and test names. The match is anchored on the whole host name, so `notgithub.com` and
#          `github.com.other.net` are not allowed.
# Allowed by VALUE, anywhere: the family fake account ids as exact 12-digit tokens, also inside an ARN:
# 000000000000, 123456789012, 999999999999, 999988887777, 555555555555, 111122223333. Any other id fails.
# The only exempt path is the exact file scripts/ci/no_identifiers.sh (it holds the patterns). Every
# allowance is an anchored match on the `file:line:text` output line, never a substring of the line.
# Limits of a line grep: a value split over lines or built from pieces can pass; a host under a top-level
# domain that is not in the list is not seen.
# Exit code 2 (a missing area or any grep error) fails the step: it cannot pass by searching nothing.
set -euo pipefail

areas=(aws/cloudformation .github/workflows docs azure)
files=(.env.example)
targets=("${areas[@]}" "${files[@]}")

# hits <allow-regex> <grep arguments...>: print matching lines that are not allowed; return 1 when any
# remain, 0 when clean; a grep error (exit code 2) ends the scan with 2.
hits() {
  local allow=$1 out rc=0
  shift
  out=$(grep -rnI --exclude-dir=.terraform --exclude-dir=__pycache__ --exclude-dir=.pytest_cache \
    --exclude-dir=.venv --exclude-dir=node_modules "$@" 2>&1) || rc=$?
  if [ "$rc" -gt 1 ]; then echo "$out"; exit 2; fi
  out=$(printf '%s\n' "$out" | grep -vE -e '^$' -e "$allow" || true)
  if [ -n "$out" ]; then echo "$out"; return 1; fi
  return 0
}

scan() { # exit 1 when a reference is found, 0 when clean, 2 on a grep error such as a missing path
  local found=0 own='^scripts/ci/no_identifiers\.sh:[0-9]+:'
  local fake_ids='000000000000|123456789012|999999999999|999988887777|555555555555|111122223333'
  local public_hosts='example\.(com|org|net)|amazonaws\.com|amazon\.com|github\.com|githubusercontent\.com'
  public_hosts+='|pypi\.org|python\.org|json-schema\.org|swagger\.io|w3\.org|diagrams\.net|drawio\.com'
  local tlds='com|net|org|io|cloud|xyz|biz|dev|app|online|site|tech|ai|me|co|us|mx|es|uk|de|ca'
  hits "$own|:($fake_ids)\$" -oiP -e '(?<![0-9a-f])[0-9]{12}(?![0-9a-f])' "${targets[@]}" || found=1
  hits "$own|:($fake_ids):\$" -oiE -e 'arn:(aws[a-z-]*|\$\{AWS::Partition\}):[a-z0-9-]*:[a-z0-9-]*:[0-9]{12}:' \
    -e 'arn:(aws[a-z-]*|\$\{AWS::Partition\}):s3:::[a-z0-9]' "${targets[@]}" || found=1
  hits "$own|:[^@]*@(([a-z0-9-]+\.)*example\.(com|org|net)|([a-z0-9-]+\.)*(invalid|test))\$" \
    -oiE -e '[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+' "${targets[@]}" || found=1
  hits "$own|:([a-z0-9-]+\.)*($public_hosts|invalid|test)\$" \
    -oiP -e "(?<![a-z0-9-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+(?:$tlds)(?![a-z0-9-])" "${targets[@]}" || found=1
  exit "$found"
}

# expect_exit <wanted> <label>: run the scan in the current directory and require that exit code.
expect_exit() {
  local wanted=$1 label=$2 rc=0
  (scan >/dev/null 2>&1) || rc=$?
  if [ "$rc" -ne "$wanted" ]; then
    echo "::error::Negative test failed for $label (exit code $rc, wanted $wanted)"
    exit 1
  fi
}

make_case() { # make_case <dir>: an empty copy with every area and file present
  local dir=$1 area file
  rm -rf "$dir"
  for area in "${areas[@]}"; do mkdir -p "$dir/$area"; done
  for file in "${files[@]}"; do : > "$dir/$file"; done
}

negative_test() {
  local probe entry planted content fake
  probe=$(mktemp -d)
  # planted file | content; each must be caught (exit 1) alone in an otherwise empty copy
  # shellcheck disable=SC2016 # the plants are literal template lines, nothing to expand
  local -a plants=(
    'aws/cloudformation/templates/x.yaml|Value: 210987654321'
    'aws/cloudformation/parameters/x.json|{"Account": "210987654321"}'
    'aws/cloudformation/samconfig.toml|account = "210987654321"'
    '.github/workflows/x.yml|run: echo 210987654321'
    'docs/x.md|The account is 210987654321.'
    'docs/x.html|<p>210987654321</p>'
    'aws/cloudformation/templates/g.yaml|Value: acct210987654321'
    'aws/cloudformation/templates/x.template|Resource: arn:aws:iam::210987654321:role/x'
    '.github/workflows/y.yml|role: arn:aws-us-gov:sns:us-east-2:210987654321:t'
    'aws/cloudformation/templates/y.yaml|Resource: arn:aws:s3:::my-bucket'
    'aws/cloudformation/templates/p.yaml|Resource: !Sub "arn:${AWS::Partition}:s3:::bkt"'
    'aws/cloudformation/templates/q.yaml|Resource: !Sub "arn:${AWS::Partition}:iam::210987654321:role/x"'
    'aws/cloudformation/templates/r.yaml|Resource: arn:aws-cn:s3:::bkt'
    'docs/y.md|Role arn:aws:iam::210987654321:role/x'
    'docs/z.md|A fake id next to a real one: 123456789012 and 210987654321'
    'docs/w.md|Near miss of a fake id: 123456789013'
    'docs/sub/no_identifiers.sh|X=210987654321'
    'docs/m.md|Write to person@unlisted-host.com for support.'
    'aws/cloudformation/parameters/m.json|{"SupportEmail": "person@unlisted-host.com"}'
    '.github/workflows/m.yml|run: echo person@unlisted-host.com'
    'azure/README.md|Contact person@unlisted-host.com'
    '.env.example|SUPPORT_EMAIL=person@unlisted-host.com'
    'docs/h.md|The API lives at https://api.unlisted-host.com/calculate.'
    'aws/cloudformation/parameters/h.json|{"WebOrigin": "https://api.unlisted-host.com"}'
    '.github/workflows/h.yml|run: curl api.unlisted-host.com'
    'docs/u.md|HOST API.UNLISTED-HOST.COM'
    '.env.example|WEB_ORIGIN=https://api.unlisted-host.com'
    'docs/n.md|https://notgithub.com/x and https://github.com.unlisted-host.com/x'
    'docs/e.md|person@example.com.unlisted-host.com'
  )
  for entry in "${plants[@]}"; do
    planted=${entry%%|*}
    content=${entry#*|}
    make_case "$probe/case"
    mkdir -p "$probe/case/docs/sub"
    mkdir -p "$(dirname "$probe/case/$planted")"
    printf '%s\n' "$content" > "$probe/case/$planted"
    (cd "$probe/case" && expect_exit 1 "$planted")
  done
  # allowed or excluded content must stay clean (exit 0)
  make_case "$probe/case"
  mkdir -p "$probe/case/scripts/ci"
  printf '%s\n' 'AllowedPattern: "^arn:aws:acm:us-east-1:[0-9]{12}:certificate/x$"' \
    > "$probe/case/aws/cloudformation/ok.yaml"
  printf '%s\n' '"zh:2f07ab356718267299e10b6072472ded29d82753883027bf43bcd687ac72feb2",' > "$probe/case/docs/hash.txt"
  printf '%s\n' 'X=210987654321 person@unlisted-host.com api.unlisted-host.com' \
    > "$probe/case/scripts/ci/no_identifiers.sh"
  printf '%s\n' 'Mail person@example.com, x@host.invalid; see https://ai.example.net/x, https://docs.aws.amazon.com/a,' \
    'https://abc.execute-api.us-east-2.amazonaws.com/dev, https://github.com/o/r, handler.py, scripts/ci_local.sh' \
    > "$probe/case/docs/ok_hosts.md"
  for fake in 000000000000 123456789012 999999999999 999988887777 555555555555 111122223333; do
    printf '%s\n' "ID=$fake" "A=arn:aws:iam::$fake:role/x" >> "$probe/case/docs/ok_fake.md"
    printf '%s\n' "id: \"$fake\"" >> "$probe/case/.github/workflows/ok_fake.yml"
  done
  (cd "$probe/case" && expect_exit 0 "allowed and excluded content")
  # an empty directory has no area at all: the scan must fail with exit code 2
  rm -rf "$probe/case"
  mkdir -p "$probe/case"
  (cd "$probe/case" && expect_exit 2 "missing paths")
  rm -rf "$probe"
}

negative_test
rc=0
(scan) || rc=$?
if [ "$rc" -eq 2 ]; then
  echo "::error::The identifier scan failed (missing path or grep error)"
  exit 1
elif [ "$rc" -ne 0 ]; then
  echo "::error::Account id, ARN, e-mail address or domain found (see the lines above)"
  exit 1
fi
echo "No account id, ARN, e-mail address or domain in ${targets[*]}"
