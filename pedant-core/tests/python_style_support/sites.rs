//! Each Python check fires on its pattern and stays quiet on the near misses
//! beside it.

use crate::source_style::{SiteRow, assert_covers, assert_messages, assert_sites};

const EXCEPTIONS: &[SiteRow] = &[
    (
        "swallowed-exception",
        "try:\n    a()\nexcept ValueError:\n    pass\ntry:\n    a()\nexcept:\n    ...\ntry:\n    a()\nexcept Exception:\n    \"\"\"Why.\"\"\"\n    # And how.\n    pass\n",
        &[(3, 1, "ValueError"), (7, 1, "except"), (11, 1, "Exception")],
    ),
    (
        "swallowed-exception",
        "try:\n    a()\nexcept ValueError:\n    b()\nexcept* KeyError:\n    pass\n",
        &[(5, 1, "KeyError")],
    ),
    (
        "generic-catch",
        "try:\n    a()\nexcept Exception:\n    log()\nexcept (ValueError, BaseException) as e:\n    log(e)\nexcept:\n    log()\nexcept builtins.Exception:\n    log()\nexcept ValueError, Exception:\n    log()\n",
        &[
            (3, 1, "Exception"),
            (5, 1, "(ValueError, BaseException)"),
            (7, 1, "except"),
            (9, 1, "builtins.Exception"),
            (11, 1, "ValueError, Exception"),
        ],
    ),
    // An empty clause is the other check's, and a clause that raises hides
    // nothing.
    (
        "generic-catch",
        "try:\n    a()\nexcept Exception:\n    pass\nexcept Exception:\n    log()\n    raise\nexcept Exception as e:\n    if x:\n        raise Y() from e\nexcept ValueError:\n    log()\nexcept Exception:\n    def f():\n        raise\n",
        &[(13, 1, "Exception")],
    ),
    (
        "generic-catch",
        "import contextlib\nfrom contextlib import suppress as quiet\nwith contextlib.suppress(Exception):\n    a()\nwith quiet(ValueError, BaseException):\n    a()\nwith contextlib.suppress(ValueError):\n    a()\nwith suppress(Exception):\n    a()\n",
        &[(3, 6, "contextlib.suppress"), (5, 6, "quiet")],
    ),
    (
        "dropped-exception-cause",
        "try:\n    a()\nexcept E as e:\n    raise X(e)\nexcept F:\n    if b:\n        raise errors.Y(\"y\")\n",
        &[(4, 5, "X"), (7, 9, "errors.Y")],
    ),
    (
        "dropped-exception-cause",
        "try:\n    a()\nexcept E as e:\n    raise\nexcept F as e:\n    raise e\nexcept G as e:\n    raise X() from e\nexcept H:\n    raise X() from None\nexcept I:\n    raise SystemExit(1)\nexcept J:\n    def f():\n        raise X()\nraise X()\n",
        &[],
    ),
];

const ASYNC: &[SiteRow] = &[
    (
        "blocking-in-async",
        "import time, subprocess as sp, os\nimport urllib.request\nimport requests\nfrom socket import create_connection\nasync def f():\n    time.sleep(1)\n    sp.run(x)\n    os.system(x)\n    urllib.request.urlopen(x)\n    requests.get(x)\n    create_connection(x)\n    open(x)\n    class A:\n        time.sleep(1)\n",
        &[
            (6, 5, "time.sleep"),
            (7, 5, "sp.run"),
            (8, 5, "os.system"),
            (9, 5, "urllib.request.urlopen"),
            (10, 5, "requests.get"),
            (11, 5, "create_connection"),
            (12, 5, "open"),
            (14, 9, "time.sleep"),
        ],
    ),
    (
        "blocking-in-async",
        "import time\nimport asyncio\nfrom trio import sleep\nasync def f():\n    await asyncio.sleep(1)\n    await asyncio.to_thread(time.sleep, 1)\n    await sleep(1)\n    def g():\n        time.sleep(1)\n    h(lambda: time.sleep(1))\n    os.system(x)\ndef g():\n    time.sleep(1)\n",
        &[],
    ),
    // Building a request sends nothing.
    (
        "blocking-in-async",
        "import requests\nasync def f():\n    requests.Request(\"GET\", url)\n    requests.Session()\n",
        &[],
    ),
    // A name the file binds is not the builtin.
    (
        "blocking-in-async",
        "from aiofiles import open\nasync def f():\n    open(x)\n",
        &[],
    ),
    (
        "blocking-in-async",
        "def open(x):\n    pass\nasync def f():\n    open(x)\n",
        &[],
    ),
];

const STATE: &[SiteRow] = &[
    (
        "mutable-module-state",
        "import collections\nA = []\nB: dict = {}\nC = set()\nD = collections.defaultdict(list)\nE = [x for x in y]\ndef f():\n    A.append(1)\n    B[k] = 2\n    C.add(3)\n    del D[k]\n    E[0] += 1\n",
        &[
            (2, 1, "A"),
            (3, 1, "B"),
            (4, 1, "C"),
            (5, 1, "D"),
            (6, 1, "E"),
        ],
    ),
    (
        "mutable-module-state",
        "COUNT = 0\ndef f():\n    global COUNT, OTHER\n    COUNT += 1\n    OTHER = 2\ndef g():\n    global READ\n    return READ\n",
        &[(1, 1, "COUNT"), (3, 5, "OTHER")],
    ),
    (
        "mutable-module-state",
        "class A:\n    def f(self):\n        CACHE.clear()\nCACHE = {}\nCACHE['k'] = 1\n",
        &[(4, 1, "CACHE")],
    ),
    // Module code that fills a container, a local of the same name, and a
    // constant are no shared state.
    (
        "mutable-module-state",
        "A = []\nA.append(1)\nB = {}\nC = (1, 2)\nD = []\ndef f(B):\n    B[k] = 1\n    C.count(1)\n    D = []\n    D.append(1)\n    A.copy()\n",
        &[],
    ),
    (
        "mutable-module-state",
        "A = []\ndef f():\n    for A in y:\n        A.append(1)\n    def g():\n        A = []\n        def h():\n            A.append(1)\n",
        &[],
    ),
];

#[test]
fn each_python_check_fires_on_its_pattern() {
    assert_sites("a.py", EXCEPTIONS);
    assert_sites("a.py", ASYNC);
    assert_sites("a.py", STATE);
}

const MESSAGES: &[(&str, &str, &str)] = &[
    (
        "swallowed-exception",
        "try:\n    a()\nexcept E:\n    pass\n",
        "`E` is caught and dropped, handle it, narrow it, use `contextlib.suppress` with the narrow type, or let it propagate",
    ),
    (
        "generic-catch",
        "try:\n    a()\nexcept Exception:\n    b()\n",
        "`Exception` covers programming errors too, catch the type the call raises, or let it propagate",
    ),
    (
        "dropped-exception-cause",
        "try:\n    a()\nexcept E:\n    raise X()\n",
        "`X` is raised without the caught exception, add `from e`, or `from None` to hide it on purpose",
    ),
    (
        "blocking-in-async",
        "import time\nasync def f():\n    time.sleep(1)\n",
        "`time.sleep` blocks the event loop, use an async library, `asyncio.to_thread`, or a plain `def`",
    ),
    (
        "mutable-module-state",
        "A = []\ndef f():\n    A.append(1)\n",
        "`A` is module state that a function changes, pass it in, or keep it in a class that owns it",
    ),
];

#[test]
fn each_python_message_is_exact() {
    assert_messages("src/a.py", MESSAGES);
    assert_covers("python", MESSAGES);
    assert_covers("exceptions", MESSAGES);
}
