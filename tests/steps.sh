# Print the setup of a test as rows of the same table as its steps.
# usage: setup_header; setup "description" "standard FS command" "overlay command"
# An empty command means the step does not apply to that side.

setup_header() {
    setup_number=0
    python3 "$SRC/compare.py" header setup
}

setup() {
    local result=() command
    for command in "$2" "$3"; do
        if [ -z "$command" ]; then
            result+=("-")
        elif eval "$command"; then
            result+=("ok")
        else
            result+=("ERROR")
        fi
    done
    setup_number=$((setup_number + 1))
    python3 "$SRC/compare.py" row "S$setup_number" "$1" ok "${result[@]}"
    [[ ${result[*]} != *ERROR* ]]
}
