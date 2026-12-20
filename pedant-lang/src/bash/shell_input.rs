//! Where a shell reads its commands from, by the arguments it is given.

/// What a `sh`, `bash`, or `zsh` command line makes the shell run.
pub(super) enum Input<'words> {
    /// The string after `-c`.
    String(&'words str),
    /// A script file, or a process substitution in its place.
    File(&'words str),
    /// Its standard input.
    Standard,
}

impl<'words> Input<'words> {
    pub(super) fn of(arguments: &[&'words str]) -> Self {
        let mut rest = arguments.iter().copied();
        while let Some(argument) = rest.next() {
            match Argument::of(argument) {
                Argument::Script(input) => return input,
                Argument::CommandString => {
                    return rest.next().map_or(Self::Standard, Self::String);
                }
                Argument::TakesNext => {
                    rest.next();
                }
                Argument::Alone => {}
            }
        }
        Self::Standard
    }
}

/// What one argument says about the ones after it.
enum Argument<'words> {
    /// The script itself. What follows is for the script to read.
    Script(Input<'words>),
    /// `-c`: the next argument is the script.
    CommandString,
    /// A redirect with its target apart, or `-o` with the option it sets.
    TakesNext,
    /// Any other option, and a redirect with its target attached.
    Alone,
}

impl<'words> Argument<'words> {
    fn of(argument: &'words str) -> Self {
        let option = argument.starts_with(['-', '+']);
        match argument {
            "-" | "-s" => Self::Script(Input::Standard),
            _ if takes_command_string(argument) => Self::CommandString,
            _ if is_redirect(argument) && argument.ends_with(['<', '>']) => Self::TakesNext,
            _ if option && argument.ends_with('o') => Self::TakesNext,
            _ if option || is_redirect(argument) => Self::Alone,
            _ => Self::Script(Input::File(argument)),
        }
    }
}

/// Whether `argument` is the option that makes a shell run its next argument:
/// `-c`, alone or last of a group such as `-lc`.
fn takes_command_string(argument: &str) -> bool {
    argument.starts_with('-') && !argument.starts_with("--") && argument.ends_with('c')
}

/// Whether `word` redirects a stream. A process substitution is an argument.
fn is_redirect(word: &str) -> bool {
    let operator = word.trim_start_matches(|digit: char| digit.is_ascii_digit());
    operator.starts_with(['<', '>']) && !is_process(operator)
}

/// Whether `word` is a process substitution that a command reads.
pub(super) fn is_process(word: &str) -> bool {
    word.starts_with("<(")
}
