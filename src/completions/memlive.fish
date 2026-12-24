# Completes memlive's command lines with the Tab key, in fish.
# To turn it on, add this line to ~/.config/fish/config.fish, and open a new terminal:
#
#   memlive completions fish | source
#
# At each Tab, this asks memlive what can stand at the cursor. It knows nothing of
# memlive's commands and options itself, so it stays right when memlive is updated.

function __memlive_complete
    # Versions of fish before 4 have no -x. Their -o leaves ~ and $HOME as they are.
    set -l before (commandline -xpc 2>/dev/null)
    or set before (commandline -opc)
    set -l typed (commandline -ct)
    set -l word (string unescape -- $typed)

    # The memlive that is typed, if that is a path. Else the installed one.
    set -l memlive (string replace -r '^~/' $HOME/ -- $before[1])
    string match -q '*/*' -- $memlive; and test -f $memlive -a -x $memlive
    or set memlive memlive
    # If that is not there, fish would say so in the middle of the command line.
    command -q $memlive; or return

    set -l question completions fish
    # What follows sudo or doas is completed by a function with its name.
    string match -qr '__fish_complete_(sudo|doas|subcommand_root)' -- (status stack-trace)
    and set -a question --for-root

    for line in (command $memlive $question -- $before "$word" 2>/dev/null)
        set -l answer (string split \t -- $line)
        # Of --option=value, fish completes the whole.
        set -l option (string match -r -- '^-[^=]*=' "$typed")
        set -l value (string replace -r -- '^-[^=]*=' '' "$typed")
        switch $answer[1]
            case word
                printf '%s\t%s\n' $answer[2] $answer[3]
            case files
                set -l ending (string escape --style=regex -- $answer[2])
                set -l files (complete -C "'' $value")
                test -n "$ending"
                and set files (string match -r "^[^\t]*(?:/|\.$ending)(?:\t.*)?\$" -- $files)
                printf '%s\n' "$option"$files
            case directories
                printf '%s\n' "$option"(complete -C "'' $value" | string match -r '^[^\t]*/(?:\t.*)?$')
            case command
                # Another command line begins at this word, which is counted from 0.
                set -l words (string escape -- $before[(math $answer[2] + 1)..])
                complete -C (string join ' ' -- $words $typed)
        end
    end
end

complete -c memlive -kfa '(__memlive_complete)'
