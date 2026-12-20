//! What Go and its standard library say about a function, for a reader with no
//! types.

/// Functions by the import path of their package.
pub(super) type Functions = &'static [(&'static str, &'static [&'static str])];

/// Functions whose last result is an error.
pub(super) const FALLIBLE: Functions = &[
    ("encoding/json", &["Marshal", "MarshalIndent", "Unmarshal"]),
    ("io", &["Copy", "ReadAll", "ReadFull"]),
    (
        "net/http",
        &["Get", "NewRequest", "NewRequestWithContext", "Post"],
    ),
    ("net/url", &["Parse"]),
    (
        "os",
        &[
            "Chdir",
            "Create",
            "Getwd",
            "Mkdir",
            "MkdirAll",
            "Open",
            "OpenFile",
            "ReadDir",
            "ReadFile",
            "Remove",
            "RemoveAll",
            "Rename",
            "Setenv",
            "Stat",
            "WriteFile",
        ],
    ),
    (
        "strconv",
        &["Atoi", "ParseBool", "ParseFloat", "ParseInt", "ParseUint"],
    ),
    ("time", &["Parse", "ParseDuration"]),
];

/// Functions that end the goroutine or the program.
pub(super) const TERMINAL: Functions = &[
    (
        "log",
        &["Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln"],
    ),
    ("os", &["Exit"]),
    ("runtime", &["Goexit"]),
];

/// The type that a struct must not keep.
pub(super) const CONTEXT: Functions = &[("context", &["Context"])];

/// The builtin functions that give a value, and the predeclared types. None of
/// them gives an error.
pub(super) const ERRORLESS: &[&str] = &[
    "any",
    "append",
    "bool",
    "byte",
    "cap",
    "comparable",
    "complex",
    "complex128",
    "complex64",
    "copy",
    "float32",
    "float64",
    "imag",
    "int",
    "int16",
    "int32",
    "int64",
    "int8",
    "len",
    "make",
    "max",
    "min",
    "new",
    "real",
    "recover",
    "rune",
    "string",
    "uint",
    "uint16",
    "uint32",
    "uint64",
    "uint8",
    "uintptr",
];
