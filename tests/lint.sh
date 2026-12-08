#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Checks the rules of CONTRIBUTING.md that a script can check. No line
# passes 100 columns, no accessor hands out &mut into the region, nothing
# writes through a Wide's `get`, and every SPDX line names its file's
# license.
# usage: tests/lint.sh
set -u
cd "$(dirname "$0")/.."
rc=0

# Each check passes when it finds nothing. So a file list that git cannot
# give stops the lint, and a check that does not run fails it.
tracked() {
	list=$(git ls-files -- "$@") && [ -n "$list" ] && printf '%s\n' "$list"
}
if ! texts=$(tracked '*.rs' '*.c' '*.h' '*.sh' '*.toml' '*.md') ||
	! sources=$(tracked 'crates/*/src/*.rs') ||
	! rust=$(tracked 'crates/*/src/*.rs' 'crates/*/tests/*.rs') ||
	! everything=$(tracked); then
	echo "lint: git does not list the files to check"
	exit 1
fi
# Runs the awk program $2 over the files listed in $1, one per line.
scan() {
	printf '%s\n' "$1" | xargs -d '\n' awk "$2"
}
not_run() {
	echo "lint: the $1 check did not run"
	rc=1
}

# 1. No line over 100 columns, with a tab taken to the next stop of 8 as an
#    editor shows it. A markdown table row and a verbatim sample in a
#    fenced block are exempt, since wrapping either would misreport it.
long=$(scan "$texts" '
	function columns(line,    width, at) {
		width = 0
		for (at = 1; at <= length(line); at++) {
			if (substr(line, at, 1) == "\t")
				width += 8 - width % 8
			else
				width++
		}
		return width
	}
	FNR == 1 {
		fence = 0
		markdown = FILENAME ~ /\.md$/
	}
	markdown && /^[ \t]*```/ { fence = !fence; next }
	markdown && (fence || /^[ \t]*\|/) { next }
	{
		width = index($0, "\t") ? columns($0) : length($0)
		if (width > 100)
			print FILENAME ":" FNR ": " width " columns"
	}
') || not_run "column"
if [ -n "$long" ]; then
	echo "lines over 100 columns:"
	echo "$long" | sed 's/^/  /'
	rc=1
fi

# 2. A slot accessor returns &T. A &mut into the region asserts that
#    nothing else reads those bytes, which the stripe lock does not give.
#    A method on &self, &'a self or self: &T is refused if its return type
#    holds a &mut anywhere, as in Option<&mut T>. The parameters of a
#    callable it returns, as in Box<dyn FnMut(&mut T)>, are left out,
#    since the caller passes that reference in. Each signature is read
#    across lines, since rustfmt wraps long ones. Its parameters end at
#    their matching parenthesis, so a ; or { inside them cannot cut it
#    short. Its return type ends at the body, at the ; of a declaration,
#    at the } that ends a macro's body or at a where clause. A signature
#    the check cannot read fails the lint.
muts=$(scan "$sources" '
	BEGIN {
		# The longest signature the check reads, in characters.
		longest = 4000
		named_fn = "[^A-Za-z0-9_$]fn[ \t\n]+[A-Za-z_$][A-Za-z0-9_$]*"
		where = "^[^A-Za-z0-9_]where[^A-Za-z0-9_]"
		lifetime = "(" sprintf("%c", 39) "[A-Za-z_][A-Za-z0-9_]*[ \t\n]+)?"
		ref_self = "^&[ \t\n]*" lifetime "self([^A-Za-z0-9_]|$)"
		typed_self = "^(mut[ \t\n]+)?self[ \t\n]*:[ \t\n]*&"
		typed_mut_self = typed_self "[ \t\n]*" lifetime "mut([^A-Za-z0-9_]|$)"
		mut_ref = "&[ \t\n]*" lifetime "mut([^A-Za-z0-9_]|$)"
		# The parameter list of a callable follows one of these names.
		callables = "Fn|FnMut|FnOnce|AsyncFn|AsyncFnMut|AsyncFnOnce|fn"
		callable = "(^|[^A-Za-z0-9_])(" callables ")[ \t\n]*$"
	}
	FNR == 1 {
		if (NR > 1)
			signatures()
		file = FILENAME
		# The newline in front lets a fn on the first line match.
		text = "\n"
		lines = 0
	}
	{
		code = $0
		sub(/\/\/.*/, "", code)
		start[++lines] = length(text) + 1
		text = text code "\n"
	}
	END {
		if (NR > 0)
			signatures()
		exit unread
	}
	function signatures(    from) {
		from = 1
		while (match(substr(text, from), named_fn)) {
			check(from + RSTART, from + RSTART + RLENGTH - 1)
			from += RSTART + RLENGTH - 1
		}
	}
	# Checks the fn whose keyword is at fn_at and whose name ends before at.
	function check(fn_at, at,    params_end, params, end) {
		at = skip_space(at)
		if (substr(text, at, 1) == "<") {
			at = past_group(at, "<", ">")
			if (at == 0) {
				cannot_read(fn_at)
				return
			}
			at = skip_space(at)
		}
		if (substr(text, at, 1) != "(")
			return
		params_end = past_group(at, "(", ")")
		if (params_end == 0) {
			cannot_read(fn_at)
			return
		}
		params = substr(text, at + 1, params_end - at - 2)
		sub(/^[ \t\n]+/, "", params)
		if (params !~ ref_self && (params !~ typed_self || params ~ typed_mut_self))
			return
		at = skip_space(params_end)
		if (substr(text, at, 2) != "->")
			return
		end = return_end(at + 2)
		if (outside_callables(substr(text, at + 2, end - at - 2)) ~ mut_ref)
			print file ":" line_of(fn_at) ": " flat(substr(text, fn_at, end - fn_at))
	}
	# The return type without the parameter lists of the callables in it.
	# A tuple or an array keeps its &mut, since returning one hands out
	# the reference.
	function outside_callables(type,    out, at, char, depth, skip) {
		out = ""
		depth = 0
		skip = 0
		for (at = 1; at <= length(type); at++) {
			char = substr(type, at, 1)
			if (char == "(") {
				depth++
				if (skip == 0 && substr(type, 1, at - 1) ~ callable)
					skip = depth
			} else if (char == ")") {
				if (skip == depth)
					skip = 0
				depth--
			} else if (skip == 0) {
				out = out char
			}
		}
		return out
	}
	function skip_space(at) {
		while (substr(text, at, 1) ~ /[ \t\n]/)
			at++
		return at
	}
	# The position just past the closer that matches the opener at at, or 0.
	# Only the one pair is counted, so a shift in an array length cannot
	# close a parenthesis. The > of -> closes nothing.
	function past_group(at, opener, closer,    depth, char, last) {
		depth = 0
		for (last = at + longest; at < last && at <= length(text); at++) {
			char = substr(text, at, 1)
			if (char == "-" && substr(text, at + 1, 1) == ">")
				at++
			else if (char == opener)
				depth++
			else if (char == closer && --depth == 0)
				return at + 1
		}
		return 0
	}
	# The position where a return type that starts at at ends.
	function return_end(at,    depth, char, last) {
		depth = 0
		for (last = at + longest; at < last && at <= length(text); at++) {
			char = substr(text, at, 1)
			if (char == "(" || char == "[")
				depth++
			else if (char == ")" || char == "]")
				depth--
			else if (depth == 0 && (char == "{" || char == ";" || char == "}"))
				break
			else if (depth == 0 && substr(text, at - 1, 7) ~ where)
				break
		}
		return at
	}
	function cannot_read(fn_at) {
		print "lint: cannot read the fn at " file ":" line_of(fn_at) > "/dev/stderr"
		unread = 1
	}
	function line_of(at,    line) {
		for (line = lines; line > 1 && start[line] > at; line--)
			;
		return line
	}
	function flat(signature) {
		gsub(/[ \t\n]+/, " ", signature)
		sub(/^ /, "", signature)
		sub(/ $/, "", signature)
		return signature
	}
') || not_run "accessor"
if [ -n "$muts" ]; then
	echo "an accessor hands out &mut into the region:"
	echo "$muts" | sed 's/^/  /'
	rc=1
fi

# 3. `get` returns a copy, so assigning through it, or taking a &mut to
#    it, changes a temporary that is dropped at the end of the statement.
#    It compiles and does nothing. `Wide::update` is the way to change one
#    field. The match runs over whole statements, which join their lines
#    with a space, and a path may hold spaces. So rustfmt's wrapping of a
#    long path, one segment per line, can't hide it. The report names the
#    line where the fault starts.
gets=$(scan "$rust" '
	BEGIN {
		# An accessor path after get(), then an assignment that is not
		# a comparison or the => of a match arm.
		assign = "\\.get\\(\\)[ \t]*[.[][A-Za-z_0-9.[\\] \t]*"
		assign = assign "([-+|&^*/%]|<<|>>)?=[^=>]"
		# A &mut to what get() returns, through a path that may call a
		# method, as in &mut engine.file_slot(i).id.get().
		borrow = "&[ \t]*mut[ \t]+([A-Za-z_0-9.[\\] \t]|\\([^()]*\\))*\\.get\\(\\)"
	}
	FNR == 1 {
		if (NR > 1)
			statements()
		file = FILENAME
		all = ""
		lines = 0
	}
	{
		code = $0
		sub(/\/\/.*$/, "", code)
		source[++lines] = code
		start[lines] = length(all) + 2
		all = all " " code
	}
	END {
		if (NR > 0)
			statements()
	}
	function statements(    count, piece, which, at, statement) {
		count = split(all, piece, ";")
		at = 1
		for (which = 1; which <= count; which++) {
			# UnsafeCell::get inside the Wide methods is fine. Its
			# stand-in is as long, so a match stays at its place.
			statement = piece[which]
			gsub(/self\.0\.get\(\)/, "self.0.CELL_", statement)
			if (match(statement, assign) || match(statement, borrow))
				report(at + RSTART - 1)
			at += length(piece[which]) + 1
		}
	}
	function report(at,    line, text) {
		for (line = lines; line > 1 && start[line] > at; line--)
			;
		text = source[line]
		sub(/^[ \t]+/, "", text)
		print file ":" line ": " text
	}
') || not_run "get()"
if [ -n "$gets" ]; then
	echo "a write through get(): it changes a temporary and is lost."
	echo "use Wide::update(|v| ...) instead:"
	echo "$gets" | sed 's/^/  /'
	rc=1
fi

# 4. The public headers, the tnl_abi and tnlock-client crates and the
#    examples are MIT (LICENSE), so that any program can build them in.
#    Every other file is LGPL-3.0-or-later (COPYING.LESSER). [S] keeps
#    this file from matching itself.
spdx=$(printf '%s\n' "$everything" |
	xargs -d '\n' grep -Hn '[S]PDX-License-Identifier:' 2>/dev/null)
[ -n "$spdx" ] || not_run "license"
other=$(printf '%s\n' "$spdx" | awk '
{
	path = substr($0, 1, index($0, ":") - 1)
	if (path == "include/tnlock.h" || path == "include/tnlock_iter.h" ||
	    path ~ /^(crates\/abi|crates\/client|examples)\//)
		want = "MIT"
	else
		want = "LGPL-3\\.0-or-later"
	if ($0 !~ ("[S]PDX-License-Identifier: " want "( |$)"))
		print
}')
if [ -n "$other" ]; then
	echo "an SPDX line that names the wrong license:"
	echo "$other" | sed 's/^/  /'
	rc=1
fi

[ $rc -eq 0 ] && echo "lint: ok"
exit $rc
