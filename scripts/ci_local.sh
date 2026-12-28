#!/usr/bin/env bash
# The ONLY place where the commands of the CI jobs are written. The workflows ci.yml, aws-ci.yml and azure-ci.yml
# set up Python and call `bash scripts/ci_local.sh <job>`; the local run calls the same script, so both run the
# same commands. The deploy and destroy workflows, custom-rules-scan.yml and the generated security-scan.yml are
# not here.
#
# Usage: bash scripts/ci_local.sh [job ...]
#   jobs (same names as the workflow jobs): governance actionlint docs python cloudformation terraform scripts azure
#   no argument runs every job; every job runs even when an earlier one fails, a table closes the run and the exit
#   code is not zero when any job failed. Run it from anywhere: it changes to the repository root.
# Environment variables (all optional):
#   CI_ENV_DIR   folder of the tool environments (default: <repository>/.venv/ci, git-ignored)
#   CI_PYTHON    interpreter to create the environments with (default: python<PYTHON_VERSION> on PATH)
#   REPO_NAME    GitHub repository name for the repo-name tag check (default: REPOSITORY_NAME of versions.env)
#   TF_PLUGIN_CACHE_DIR   provider cache of the terraform job (default: <CI_ENV_DIR>/tf-plugins)
# Tool versions: scripts/ci/versions.env (not Python packages) and the requirements files and locks. Every tool
# environment is created here from those files (the locks with --require-hashes), never assumed to exist.
# Needs: Python at the pinned version, git, curl, jq, unzip, shellcheck (optional), network for the pinned downloads
# (the terraform job also reads the provider registry and the shared blocks repository).
# No AWS credentials are used: they are removed from the environment of the jobs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ALL_JOBS=(governance actionlint docs python cloudformation terraform scripts azure)
ENV_DIR="${CI_ENV_DIR:-$ROOT/.venv/ci}"
RUN_DIR=""
CFN_DIR=aws/cloudformation
TEMPLATES="$CFN_DIR/templates"
PARAMETERS="$CFN_DIR/parameters"

log() { printf '\n==> %s\n' "$*"; }
skip() { printf 'SKIPPED: %s\n' "$*"; }
fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

# Reads scripts/ci/versions.env as plain KEY=value lines (never sourced: a line that is not that shape is an error).
load_versions() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in '' | '#'*) continue ;; esac
    [[ "$line" =~ ^[A-Z][A-Z0-9_]*=[A-Za-z0-9._-]+$ ]] || fail "scripts/ci/versions.env: unexpected line: $line"
    export "${line?}"
  done < scripts/ci/versions.env
  : "${PYTHON_VERSION:?missing in scripts/ci/versions.env}"
  : "${ACTIONLINT_VERSION:?missing in scripts/ci/versions.env}"
  : "${ACTIONLINT_SHA256:?missing in scripts/ci/versions.env}"
  : "${TERRAFORM_VERSION:?missing in scripts/ci/versions.env}"
  : "${TERRAFORM_SHA256:?missing in scripts/ci/versions.env}"
  : "${TERRAGRUNT_VERSION:?missing in scripts/ci/versions.env}"
  : "${TERRAGRUNT_SHA256:?missing in scripts/ci/versions.env}"
  : "${REPOSITORY_NAME:?missing in scripts/ci/versions.env}"
}

# The jobs never see cloud or token credentials, and the SDKs are pointed at empty files.
clean_environment() {
  local name
  for name in $(compgen -e); do
    case "$name" in AWS_* | AZURE_* | ARM_* | GOOGLE_* | GH_TOKEN | GITHUB_TOKEN | SNYK_TOKEN) unset "$name" ;; esac
  done
  export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
  export PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
}

# Prints the path of an interpreter whose version is exactly PYTHON_VERSION.
find_python() {
  local candidate path
  for candidate in "${CI_PYTHON:-}" "python${PYTHON_VERSION}" python3 python; do
    [ -n "$candidate" ] || continue
    path="$(command -v "$candidate" 2> /dev/null)" || continue
    if "$path" -c 'import sys; sys.exit(0 if "%d.%d" % sys.version_info[:2] == sys.argv[1] else 1)' \
      "$PYTHON_VERSION" 2> /dev/null; then
      printf '%s\n' "$path"
      return 0
    fi
  done
  fail "Python $PYTHON_VERSION not found (set CI_PYTHON to an interpreter of that version)"
}

# ensure_env <name> <file>... -- <pip install argument>...
# Creates $ENV_DIR/<name> and installs the pip arguments into it. The environment is rebuilt from scratch whenever
# the interpreter, the arguments or the content of any listed file changed (a stamp holds their hash).
ensure_env() {
  local name="$1" dir stamp want have python
  shift
  local stamp_files=()
  while [ "$1" != "--" ]; do
    stamp_files+=("$1")
    shift
  done
  shift
  dir="$ENV_DIR/$name"
  python="$(find_python)"
  want="$({
    "$python" --version
    printf '%s\n' "$@"
    cat "${stamp_files[@]}"
  } | sha256sum | cut -d' ' -f1)"
  stamp="$dir/.stamp"
  have="$(cat "$stamp" 2> /dev/null || true)"
  if [ "$want" != "$have" ] || [ ! -x "$dir/bin/python" ]; then
    log "Create the '$name' environment ($("$python" --version))"
    rm -rf "$dir"
    mkdir -p "$ENV_DIR"
    "$python" -m venv "$dir"
    timeout 900 "$dir/bin/python" -m pip install --timeout 30 --retries 3 "$@"
    printf '%s\n' "$want" > "$stamp"
  fi
}

# Environment of the Python application: runtime pins plus the tools of the calculator_core dev extra.
env_python() {
  ensure_env python aws/src/requirements.txt aws/src/calculator_core/pyproject.toml -- \
    -r "$ROOT/aws/src/requirements.txt" -e "$ROOT/aws/src/calculator_core[dev]"
}

# Environment of the scripts, evaluation, docs and workflow tests.
env_dev() {
  ensure_env dev aws/scripts/requirements.txt aws/scripts/requirements-dev.txt -- \
    -r "$ROOT/aws/scripts/requirements-dev.txt"
}

# Environment of cfn-lint and the SAM CLI, hash-locked.
env_cfn() {
  ensure_env cfn aws/scripts/locks/requirements-cfn.txt -- \
    --require-hashes -r "$ROOT/aws/scripts/locks/requirements-cfn.txt"
}

# ---------------------------------------------------------------------------------------------------------------
# ci.yml

job_governance() {
  local candidates forbidden tracked_ignored
  log "[governance] No sensitive files (tracked, or untracked and not ignored)"
  candidates="$(git ls-files --cached --others --exclude-standard)"
  forbidden="$(printf '%s\n' "$candidates" | grep -E '(^|/)\.env(\.[^/]+)?$|secrets\.yml$|\.pem$|\.key$' |
    grep -vE '(^|/)\.env\.example$' || true)"
  if [ -n "$forbidden" ]; then
    fail "Sensitive files found in the repository: $forbidden"
  fi
  echo "No sensitive files found."

  log "[governance] No tracked file matches .gitignore"
  tracked_ignored="$(git ls-files --cached --ignored --exclude-standard || true)"
  if [ -n "$tracked_ignored" ]; then
    fail "Tracked files match .gitignore: $tracked_ignored"
  fi
  echo "No tracked file matches .gitignore."

  log "[governance] No identifiers"
  if [ -d "$CFN_DIR" ]; then
    bash scripts/ci/no_identifiers.sh
  else
    skip "aws/cloudformation does not exist yet: scripts/ci/no_identifiers.sh refuses a missing area and runs once it does"
  fi
}

job_actionlint() {
  local dir="$ENV_DIR/actionlint-$ACTIONLINT_VERSION"
  if [ ! -x "$dir/actionlint" ]; then
    log "[actionlint] Install actionlint $ACTIONLINT_VERSION (checksum verified)"
    bash scripts/ci/install_actionlint.sh "$ACTIONLINT_VERSION" "$ACTIONLINT_SHA256" "$dir"
  fi
  log "[actionlint] Lint .github/workflows"
  if ! command -v shellcheck > /dev/null 2>&1; then
    echo "shellcheck not found: the run: blocks are not shell-checked"
  fi
  timeout 300 "$dir/actionlint"
}

job_docs() {
  env_dev
  local bin="$ENV_DIR/dev/bin" ruff_args=()
  if git ls-files --error-unmatch -- 'scripts/diagrams/*.py' > /dev/null 2>&1; then
    [ -f scripts/tests/test_diagrams.py ] || fail "Diagram builders are tracked but scripts/tests/test_diagrams.py is missing"
  else
    skip "diagram builders are not tracked yet: they are neither linted nor checked until they are"
    ruff_args=(--extend-exclude scripts/diagrams)
  fi
  log "[docs] Ruff (lint and format)"
  "$bin/ruff" check "${ruff_args[@]}" scripts
  "$bin/ruff" format --check "${ruff_args[@]}" scripts
  log "[docs] Pytest (scripts tests)"
  timeout 900 "$bin/pytest" scripts/tests
}

# ---------------------------------------------------------------------------------------------------------------
# aws-ci.yml

job_python() {
  env_python
  local bin="$ENV_DIR/python/bin" component
  local components=(calculator_core services/nl-api services/calc-tool services/nat-scheduler)
  cd aws/src
  log "[python] Ruff (lint and format, every component)"
  "$bin/ruff" check .
  "$bin/ruff" format --check .
  for component in "${components[@]}"; do
    (
      cd "$component"
      export PYTHONPATH="src:$ROOT/aws/src/calculator_core/src"
      log "[python] $component: mypy (strict)"
      timeout 600 "$bin/mypy" src
      if [ -f .importlinter ]; then
        log "[python] $component: import-linter (hexagonal layers)"
        timeout 300 "$bin/lint-imports"
      fi
      log "[python] $component: pytest (coverage >= 85%)"
      timeout 900 "$bin/pytest"
    )
  done
}

# Parameter files must tag repo-name with the name of this repository.
check_repo_name_tag() {
  local expected="${REPO_NAME:-$REPOSITORY_NAME}" file actual
  local files=()
  shopt -s nullglob
  files=("$PARAMETERS"/*.json)
  shopt -u nullglob
  command -v jq > /dev/null 2>&1 || fail "jq not found"
  for file in "${files[@]}"; do
    actual="$(jq -r '.Tags["repo-name"] // empty' "$file")"
    if [ "$actual" != "$expected" ]; then
      fail "$file: tag 'repo-name' does not match the repository name ($expected)"
    fi
  done
  echo "repo-name = $expected in ${#files[@]} parameter files"
}

# Dummy values for the offline template checks; they are exported only for that command.
with_dummy_credentials() {
  AWS_DEFAULT_REGION=us-east-2 AWS_REGION=us-east-2 AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy "$@"
}

job_cloudformation() {
  env_cfn
  env_dev
  local cfn_bin="$ENV_DIR/cfn/bin" dev_bin="$ENV_DIR/dev/bin" template
  local templates=() parameter_files=()
  shopt -s nullglob
  templates=("$TEMPLATES"/nested/*.yaml)
  parameter_files=("$PARAMETERS"/*.json)
  shopt -u nullglob
  if [ -e "$TEMPLATES/root.yaml" ]; then templates=("$TEMPLATES/root.yaml" "${templates[@]}"); fi

  if [ "${#templates[@]}" -eq 0 ]; then
    skip "no template in $TEMPLATES yet: cfn-lint, sam validate and the package build run once templates exist"
  else
    [ -f "$TEMPLATES/root.yaml" ] || fail "$TEMPLATES/root.yaml is missing"
    log "[cloudformation] cfn-lint"
    # The versioned .cfnlintrc at the repository root (read by cfn-lint and by sam validate --lint, both run from
    # here) ignores W3002 only: the root holds local TemplateURL paths on purpose, sam package uploads and rewrites
    # them. The templates carry no lint or scan ignore of their own.
    [ -f .cfnlintrc ] || fail ".cfnlintrc is missing at the repository root"
    timeout 600 "$cfn_bin/cfn-lint" --regions us-east-2 -- "${templates[@]}"
    log "[cloudformation] SAM validate (lint, offline, dummy credentials)"
    for template in "${templates[@]}"; do
      with_dummy_credentials timeout 300 "$cfn_bin/sam" validate --lint --region us-east-2 --template-file "$template"
    done
    if [ -f aws/scripts/cfn_build.py ]; then
      log "[cloudformation] Package build (downloads the locked wheels, no AWS call)"
      timeout 900 "$dev_bin/python" aws/scripts/cfn_build.py --env dev
      log "[cloudformation] SAM build (root template)"
      with_dummy_credentials timeout 900 "$cfn_bin/sam" build \
        --template-file aws/cloudformation/templates/root.yaml --build-dir "$ENV_DIR/sam-build"
    else
      skip "aws/scripts/cfn_build.py does not exist yet: the package build and the SAM build run once it does"
    fi
  fi

  if [ "${#parameter_files[@]}" -eq 0 ]; then
    if [ "${#templates[@]}" -gt 0 ]; then
      fail "No parameter files found in $PARAMETERS"
    fi
    skip "no parameter file in $PARAMETERS yet: the repo-name tag check runs once they exist"
  else
    log "[cloudformation] Parameter files tag repo-name with the repository name"
    check_repo_name_tag
  fi
}

# install_iac <dir>: the pinned terraform and terragrunt binaries in <dir>, each download checked against the literal
# SHA-256 of versions.env before use. Also used by the setup-iac action. Nothing is done when both are already there.
install_iac() {
  local dir="$1" work base
  if [ -x "$dir/terraform-$TERRAFORM_VERSION" ] && [ -x "$dir/terragrunt-$TERRAGRUNT_VERSION" ]; then
    ln -sf "terraform-$TERRAFORM_VERSION" "$dir/terraform"
    ln -sf "terragrunt-$TERRAGRUNT_VERSION" "$dir/terragrunt"
    return 0
  fi
  log "Install Terraform $TERRAFORM_VERSION and Terragrunt $TERRAGRUNT_VERSION (checksums verified)"
  work="$(mktemp -d)"
  mkdir -p "$dir"
  base="https://releases.hashicorp.com/terraform/$TERRAFORM_VERSION"
  curl -fsSL --retry 3 --max-time 300 -o "$work/terraform.zip" "$base/terraform_${TERRAFORM_VERSION}_linux_amd64.zip"
  echo "$TERRAFORM_SHA256  $work/terraform.zip" | sha256sum -c - > /dev/null || fail "Checksum mismatch for Terraform"
  base="https://github.com/gruntwork-io/terragrunt/releases/download/v$TERRAGRUNT_VERSION"
  curl -fsSL --retry 3 --max-time 300 -o "$work/terragrunt" "$base/terragrunt_linux_amd64"
  echo "$TERRAGRUNT_SHA256  $work/terragrunt" | sha256sum -c - > /dev/null || fail "Checksum mismatch for Terragrunt"
  unzip -q -o "$work/terraform.zip" terraform -d "$work"
  install -m 0755 "$work/terraform" "$dir/terraform-$TERRAFORM_VERSION"
  install -m 0755 "$work/terragrunt" "$dir/terragrunt-$TERRAGRUNT_VERSION"
  ln -sf "terraform-$TERRAFORM_VERSION" "$dir/terraform"
  ln -sf "terragrunt-$TERRAGRUNT_VERSION" "$dir/terragrunt"
  rm -rf "$work"
}

# The key policy that the security component generates (mocked account) against the fixture of the reference policy.
# A .tftest.hcl cannot read inside the kms-key block, so the policy is read from the verbose test output.
check_key_policy() {
  local dir="$1"
  timeout 600 terraform -chdir="$dir" test -verbose -json -no-color | "$ENV_DIR/dev/bin/python" -c '
import json, sys

def find(node):
    if isinstance(node, dict) and node.get("address") == "module.kms_key.aws_kms_key.this":
        yield json.loads(node["values"]["policy"])
    for child in node.values() if isinstance(node, dict) else node if isinstance(node, list) else []:
        yield from find(child)

def ordered(policy):
    return {**policy, "Statement": sorted(policy["Statement"], key=lambda s: s["Sid"])}

reference = ordered(json.load(open(sys.argv[1], encoding="utf-8")))
states = [json.loads(line) for line in sys.stdin]  # read it all: an early stop is a SIGPIPE for terraform
policy = next(found for doc in states if doc.get("type") == "test_state" for found in find(doc["test_state"]))
if ordered(policy) != reference:
    sys.exit("::error::The generated key policy differs from the reference")
count = len(reference["Statement"])
print(f"generated key policy equals the reference ({count} statements)")
' "$dir/tests/fixtures/key_policy.json"
}

# Offline checks of aws/terraform: whatever components and units exist. They run on a copy, so the working tree keeps
# no .terraform folder or generated file. Providers and blocks are downloaded; no cloud credential, state or plan.
job_terraform() {
  env_dev
  local tools="$ENV_DIR/iac-tools" scratch="$RUN_DIR/terraform" dir before after lock
  install_iac "$tools"
  export PATH="$tools:$PATH" TF_IN_AUTOMATION=1 TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$ENV_DIR/tf-plugins}"
  mkdir -p "$TF_PLUGIN_CACHE_DIR" "$scratch"
  terraform version | head -1
  terragrunt --version

  log "[terraform] Block pins"
  "$ENV_DIR/dev/bin/python" aws/scripts/block_pins.py
  log "[terraform] Format"
  terraform fmt -check -recursive aws/terraform
  (cd aws/terraform && terragrunt hcl fmt --check)

  git ls-files -z --cached --others --exclude-standard -- aws docs |
    tar --null --ignore-failed-read -T - -cf - | tar -C "$scratch" -xf -
  export TF_CLI_ARGS_init=-backend=false
  for dir in "$scratch"/aws/terraform/components/*/; do
    dir="${dir%/}"
    log "[terraform] components/${dir##*/}: validate and mocked tests"
    # The committed lock file of the unit of the same name: same provider hashes, served from the cache.
    lock="$(find "$scratch/aws/terraform/environments" -path "*/${dir##*/}/.terraform.lock.hcl" -print -quit)"
    if [ -n "$lock" ]; then cp "$lock" "$dir/"; fi
    timeout 600 terraform -chdir="$dir" init -input=false -no-color > /dev/null
    timeout 300 terraform -chdir="$dir" validate -no-color
    timeout 600 terraform -chdir="$dir" test -no-color
    if [ -f "$dir/tests/fixtures/key_policy.json" ]; then check_key_policy "$dir"; fi
  done

  # Units: no backend and mocked dependency outputs; the values below are placeholders.
  git -C "$scratch" init -q # get_repo_root() of the units
  export TG_ALLOW_MOCKS=true TG_DOWNLOAD_DIR="$scratch/.tg" TG_STATE_BUCKET=ci-offline-bucket
  export AWS_ACCOUNT_ID=000000000000 WEB_ORIGIN=https://example.com
  export COGNITO_USER_POOL_ID=us-east-2_example COGNITO_APP_CLIENT_ID=exampleclientid
  unset SUPPORT_EMAIL TG_DESTROY
  before="$(cd "$scratch" && find aws/terraform/environments -name .terraform.lock.hcl -exec sha256sum {} + | sort -k2)"
  while IFS= read -r dir; do
    log "[terraform] unit ${dir#"$scratch"/aws/terraform/environments/}: validate"
    (cd "$dir" && timeout 600 terragrunt run --non-interactive --experiment=optional-dependency-outputs \
      --no-dependency-outputs -- validate -no-color)
  done < <(find "$scratch/aws/terraform/environments" -name terragrunt.hcl -not -path '*/.terragrunt-cache/*' -printf '%h\n' | sort)
  after="$(cd "$scratch" && find aws/terraform/environments -name .terraform.lock.hcl -exec sha256sum {} + | sort -k2)"
  [ "$before" = "$after" ] || fail "A unit has no committed .terraform.lock.hcl, or validating it changed the file"
  unset TF_CLI_ARGS_init

  # The two local proofs of tf_deploy.py (clean stop, guard on real plans) need the pinned binaries.
  log "[terraform] Deploy script tests with the pinned binaries"
  (cd aws/scripts && timeout 600 "$ENV_DIR/dev/bin/pytest" --no-cov tests/test_tf_deploy.py)
}

job_scripts() {
  env_dev
  local bin="$ENV_DIR/dev/bin" folder
  for folder in aws/scripts aws/evaluation; do
    (
      cd "$folder"
      log "[scripts] $folder: ruff (lint and format)"
      "$bin/ruff" check .
      "$bin/ruff" format --check .
      log "[scripts] $folder: mypy (strict)"
      timeout 600 "$bin/mypy" .
      log "[scripts] $folder: pytest (coverage >= 85%)"
      timeout 900 "$bin/pytest"
    )
  done
}

# ---------------------------------------------------------------------------------------------------------------
# azure-ci.yml

job_azure() {
  log "[azure] Placeholder"
  [ -f azure/README.md ] || fail "azure/README.md is missing: the Azure placeholder folder must exist"
  echo "Azure placeholder only: no Azure code to check yet."
}

# ---------------------------------------------------------------------------------------------------------------

usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; }

main() {
  local jobs=() job name fn rc started logfile status
  local names=() statuses=() seconds=() failed=0
  for job in "$@"; do
    case "$job" in
      -h | --help)
        usage
        return 0
        ;;
    esac
    [[ " ${ALL_JOBS[*]} " == *" $job "* ]] || fail "Unknown job '$job' (${ALL_JOBS[*]})"
    jobs+=("$job")
  done
  [ "${#jobs[@]}" -gt 0 ] || jobs=("${ALL_JOBS[@]}")

  load_versions
  clean_environment
  RUN_DIR="$(mktemp -d)"
  trap 'rm -rf "$RUN_DIR"' EXIT

  for name in "${jobs[@]}"; do
    fn="job_${name}"
    logfile="$RUN_DIR/$name.log"
    log "JOB $name"
    started=$SECONDS
    set +e
    (
      set -euo pipefail
      "$fn"
    ) 2>&1 | tee "$logfile"
    rc=${PIPESTATUS[0]}
    set -e
    if [ "$rc" -ne 0 ]; then
      status="FAILED (exit $rc)"
      failed=$((failed + 1))
    elif grep -q '^SKIPPED: ' "$logfile"; then
      status="PASSED (some steps skipped)"
    else
      status="PASSED"
    fi
    names+=("$name")
    statuses+=("$status")
    seconds+=("$((SECONDS - started))")
  done

  printf '\n==> Result\n'
  local index
  for index in "${!names[@]}"; do
    printf '    %-14s %-30s %5ss\n' "${names[$index]}" "${statuses[$index]}" "${seconds[$index]}"
  done
  grep -h '^SKIPPED: ' "$RUN_DIR"/*.log 2> /dev/null | sed 's/^/    /' || true
  printf '    failed %d of %d\n' "$failed" "${#names[@]}"
  [ "$failed" -eq 0 ]
}

# Sourced (by the tests of the single checks) the script only defines its functions.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
