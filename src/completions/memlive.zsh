#compdef memlive
# Completes memlive's command lines with the Tab key, in zsh.
# To turn it on, add this line at the end of ~/.zshrc, and open a new terminal:
#
#   source <(memlive completions zsh)
#
# At each Tab, this asks memlive what can stand at the cursor. It knows nothing of
# memlive's commands and options itself, so it stays right when memlive is updated.

_memlive() {
  local memlive=${(Q)words[1]} line ret=1
  local -a question answer found
  # The memlive that is typed, if that is a path. Else the installed one.
  [[ $memlive = '~/'* ]] && memlive=$HOME/${memlive[3,-1]}
  [[ $memlive = */* && -f $memlive && -x $memlive ]] || memlive=memlive

  question=(completions zsh)
  # zsh sets this for what follows sudo or doas.
  (( $#_comp_priv_prefix )) && question+=(--for-root)
  question+=(-- "${(@Q)words[1,CURRENT-1]}" "${(Q)PREFIX}")

  # The answer is for what follows the = of --option=value.
  [[ $PREFIX = -*=* ]] && compset -P 1 '*='
  for line in "${(@f)$(exec command $memlive "${(@)question}" 2>/dev/null)}"; do
    answer=("${(@ps:\t:)line}")
    case $answer[1] in
      word) found+=("${${answer[2]//\\/\\\\}//:/\\:}${answer[3]:+:${answer[3]//\\/\\\\}}") ;;
      files)
        if [[ -n $answer[2] ]]; then
          _files -g "*.$answer[2]" && ret=0
        else
          _files && ret=0
        fi
        ;;
      directories) _files -/ && ret=0 ;;
      command)
        # Another command line begins at this word, which is counted from 0.
        words=("${(@)words[answer[2]+1,-1]}")
        (( CURRENT -= answer[2] ))
        _normal -p memlive && ret=0
        ;;
    esac
  done
  # -V keeps their order.
  (( $#found )) && _describe argument found -V memlive && ret=0
  return ret
}

if [[ $funcstack[1] = _memlive ]]; then
  # zsh has loaded this file as the function.
  _memlive "$@"
else
  if (( ! $+functions[compdef] )); then
    autoload -Uz compinit && compinit -i
  fi
  compdef _memlive memlive
fi
