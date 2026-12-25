# shellcheck shell=bash
# ==============================================================================
# lib-plan.sh - plan mode of the numbered installers that accept --plan
# ------------------------------------------------------------------------------
# Source it AFTER 00-vars.env and lib-graylog.sh, and only when the installer was
# called with --plan. From then on the run shows what it would create or replace
# and writes nothing:
#   - Graylog is read by GET only. Any other request built on the CURL array
#     (api_post, api_put, api_del, post_entity, connect_pipeline, direct calls)
#     is withheld, printed as "[plan] withheld: METHOD /path", and answered with
#     a placeholder so that the installer goes on to its next step.
#   - install, chown, chmod, systemctl and sleep are replaced by functions that
#     print what they would do (install tells whether the target would change).
#   - ok() is prefixed: the "[+] ..." line of a real run reads
#     "[~] plan, not done: ...".
# A file written through a redirection cannot be intercepted here: the installers
# guard those lines themselves (plan_new_file, plan_scratch_csv). The helpers of
# lib-graylog.sh still use their temporary files (mktemp), removed as usual.
# A step that depends on an object a real run would have created just before is
# evaluated with the placeholder id in OMNI_PLAN_ID.
# ==============================================================================

export OMNI_PLAN=1
OMNI_PLAN_ID="plan-not-created"
PLAN_CSV_ORIG=""
PLAN_CSV_COPY=""
exec 9>&1   # plan lines still reach the terminal from inside $(...) and pipes

plan_say() { printf '    [plan] %s\n' "$*" >&9; }

# Every request of the installers goes through the CURL array: this guard is its first word.
omni_plan_curl() {
  local a prev="" method="" body=0 fmt="" url=""
  for a in "$@"; do
    case "${prev}" in
      -X|--request) method="${a}" ;;
      -w|--write-out) fmt="${a}" ;;
    esac
    case "${a}" in
      -d|--data|--data-*|--json|-F|--form|--form-string|-T|--upload-file) body=1 ;;
      -X?*) method="${a#-X}" ;;
      --request=*) method="${a#--request=}" ;;
      http://*|https://*) url="${a}" ;;
    esac
    prev="${a}"
  done
  if [[ -z "${method}" ]]; then
    if (( body )); then method="POST"; else method="GET"; fi
  fi
  if [[ "${method}" == "GET" && "${body}" -eq 0 ]]; then
    if [[ "${url}" == *"${OMNI_PLAN_ID}"* ]]; then
      # The object does not exist yet: answer as Graylog would (404) without asking it.
      if [[ -n "${fmt}" ]]; then printf '\n404'; return 0; fi
      return 22
    fi
    "$@"
    return
  fi
  if [[ " $* " == *" @- "* ]]; then cat >/dev/null; fi
  plan_say "withheld: ${method} ${url#"${API}"}"
  printf '{"id":"%s","stream_id":"%s"}' "${OMNI_PLAN_ID}" "${OMNI_PLAN_ID}"
  if [[ -n "${fmt}" ]]; then printf '\n200'; fi
  return 0
}
CURL=(omni_plan_curl "${CURL[@]}")

ok() { echo "    [~] plan, not done: $*"; }

# install [options] SOURCE TARGET : say whether TARGET would be created, replaced or rewritten unchanged.
install() {
  local src dst
  if (( $# < 2 )); then plan_say "would run: install $*"; return 0; fi
  src="${*: -2:1}"; dst="${*: -1}"
  if [[ -d "${dst}" || "${dst}" == */ ]]; then dst="${dst%/}/$(basename "${src}")"; fi
  if [[ ! -e "${dst}" ]]; then plan_say "would create ${dst}"
  elif cmp -s "${src}" "${dst}"; then plan_say "would rewrite ${dst} with the same content"
  else plan_say "would replace ${dst} (content differs)"; fi
  return 0
}
chown()     { return 0; }
chmod()     { return 0; }
sleep()     { return 0; }
systemctl() { plan_say "would run: systemctl $*"; return 0; }

# plan_new_file PATH WHAT : a file a real run creates only when it is absent.
plan_new_file() {
  if [[ -e "$1" ]]; then skip "$(basename "$1") existe (liste du site, non modifiee)"
  else plan_say "would create $1 ($2)"; fi
}

# plan_scratch_csv : the lines a real run appends to "$CSV" go to a scratch copy instead;
# plan_report_csv then lists them. CSV keeps pointing to the copy, so that the install that
# follows is compared with what a real run would install.
plan_scratch_csv() {
  PLAN_CSV_ORIG="${CSV}"
  PLAN_CSV_COPY="$(mktemp)"
  cat "${PLAN_CSV_ORIG}" > "${PLAN_CSV_COPY}"
  CSV="${PLAN_CSV_COPY}"
}
plan_report_csv() {
  local line found=0
  while IFS= read -r line; do
    plan_say "would append to ${PLAN_CSV_ORIG}: ${line}"; found=1
  done < <(diff "${PLAN_CSV_ORIG}" "${PLAN_CSV_COPY}" | sed -n 's/^> //p')
  if (( ! found )); then skip "${PLAN_CSV_ORIG} : aucune ligne a ajouter"; fi
}

_plan_end() {
  if [[ -n "${PLAN_CSV_COPY}" ]]; then rm -f "${PLAN_CSV_COPY}"; fi
  plan_say "end of plan: nothing was written (Graylog read by GET only)."
}
trap _plan_end EXIT
plan_say "plan mode: nothing is written. '[~] plan, not done' and '[plan] withheld' lines are what a real run would do."
