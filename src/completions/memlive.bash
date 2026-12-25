# Completes memlive's command lines with the Tab key, in bash.
# To turn it on, add this line to ~/.bashrc, and open a new terminal:
#
#   source <(memlive completions bash)
#
# At each Tab, this asks memlive what can stand at the cursor. It knows nothing of
# memlive's commands and options itself, so it stays right when memlive is updated.

_memlive() {
  local memlive line kind value from=
  # The memlive that is typed, if that is a path, or the name of one. Else the installed one.
  memlive=${BASH_ALIASES[$1]-$1}
  [[ $memlive == '~/'* ]] && memlive=$HOME/${memlive:2}
  [[ $memlive == */* && -f $memlive && -x $memlive ]] || memlive=memlive

  local question=(completions bash)
  # The package bash-completion sets one of these for what follows sudo.
  [[ -n ${_comp_root_command-}${root_command-} ]] && question+=(--for-root)
  question+=(-- "${COMP_LINE:0:COMP_POINT}" "$2" "${COMP_WORDS[@]:0:COMP_CWORD}")

  COMPREPLY=()
  while IFS= read -r line; do
    kind=${line%%$'\t'*}
    value=${line#*$'\t'}
    value=${value%%$'\t'*}
    case $kind in
      word) COMPREPLY+=("$value") ;;
      files)
        if [[ -n $value ]]; then
          compopt -o filenames -o plusdirs
          mapfile -t COMPREPLY < <(compgen -f -X "!*.$value" -- "$2")
        else
          compopt -o bashdefault -o default
        fi
        ;;
      directories) compopt -o dirnames ;;
      command) from=$value ;;
    esac
  done < <(exec "$memlive" "${question[@]}" 2>/dev/null)
  [[ -n $from ]] || return 0

  # Another command line begins at this word of COMP_WORDS. bash-completion counts in
  # `words` instead, if a completion around this one has set that.
  local words
  unset -v words
  if declare -F _comp_command_offset >/dev/null; then
    _comp_command_offset "$from"
  elif declare -F _command_offset >/dev/null; then
    _command_offset "$from"
  else
    compopt -o bashdefault -o default
    if ((COMP_CWORD == from)); then
      # The name of a program with its directory. bash then quotes the blanks in it.
      [[ $2 == */* ]] && compopt -o filenames
      mapfile -t COMPREPLY < <(compgen -c -- "$2")
    fi
  fi
}

complete -F _memlive memlive
