//! `setup.py`: a Python source and a manifest, and where its code runs.

use std::path::Path;

use pedant_lang::{FileClassification, analyze_manifest, classify_path};
use pedant_types::{Capability, ExecutionContext, Language};

use crate::language_probe::findings_for;

const DOWNLOAD: &str = "from urllib.request import urlopen\nurlopen(address)\n";

#[test]
fn setup_script_is_source_and_manifest() {
    assert_eq!(
        classify_path(Path::new("pkg/setup.py")),
        FileClassification::SourceAndManifest(Language::Python)
    );
}

/// A script that imports the build library runs at build time, whatever form
/// the import takes. Any other file, and any other name, states no context.
#[test]
fn setup_script_context_follows_its_name_and_imports() {
    let rows = [
        ("setup.py", "from setuptools import setup\n", true),
        ("pkg/setup.py", "import setuptools\n", true),
        (
            "setup.py",
            "from setuptools.command.build_py import build_py\n",
            true,
        ),
        ("setup.py", "from distutils.core import setup\n", true),
        // A build library inside another package is still the build library.
        ("setup.py", "from numpy.distutils.core import setup\n", true),
        // Only a package build takes `cmdclass`.
        (
            "setup.py",
            "from skbuild import setup\nsetup(cmdclass={\"x\": X})\n",
            true,
        ),
        ("setup.py", "import argparse\n", false),
        ("setup.py", "import setuptools_scm\n", false),
        ("build.py", "from setuptools import setup\n", false),
    ];
    for (path, import, builds) in rows {
        let source = format!("{import}{DOWNLOAD}");
        let findings = findings_for(&source, path, Language::Python);
        let expected = builds.then_some(ExecutionContext::BuildHook);
        assert!(
            findings
                .iter()
                .any(|finding| finding.capability == Capability::Network),
            "{path} with {import:?}: {findings:?}"
        );
        for finding in findings.iter() {
            assert_eq!(
                finding.execution_context, expected,
                "{path} with {import:?}: {finding:?}"
            );
        }
    }
}

/// A URL in a package's metadata is no request. Key material still reports.
#[test]
fn setup_script_metadata_urls_report_nothing() {
    let call = "setup(url='https://example.com/pkg', key='AKIA1234567890ABCDEF')\n";
    let metadata = format!("from setuptools import setup\n{call}");
    let findings = findings_for(&metadata, "setup.py", Language::Python);
    let capabilities: Box<[Capability]> =
        findings.iter().map(|finding| finding.capability).collect();
    assert_eq!(&*capabilities, &[Capability::Crypto], "{findings:?}");

    let program = findings_for(call, "setup.py", Language::Python);
    assert!(
        program
            .iter()
            .any(|finding| finding.capability == Capability::Network),
        "an ordinary program's endpoint reports: {program:?}"
    );
}

/// The manifest reading of a `setup.py` and its source reading agree on where
/// its code runs, so one rule judges every finding the script gives.
#[test]
fn every_finding_of_one_setup_script_has_one_context() {
    let rows = [
        "from skbuild import setup\nimport urllib.request\nurllib.request.urlopen(u)\nsetup(cmdclass={\"x\": X})\n",
        "from setuptools import setup\nimport urllib.request\nurllib.request.urlopen(u)\nsetup(cmdclass={\"x\": X})\n",
        "import urllib.request\nurllib.request.urlopen(u)\n",
    ];
    for source in rows {
        let manifest = analyze_manifest(Path::new("setup.py"), source);
        let code = findings_for(source, "setup.py", Language::Python);
        let mut contexts: Vec<_> = manifest
            .profile()
            .findings
            .iter()
            .chain(code.iter())
            .map(|finding| finding.execution_context)
            .collect();
        contexts.dedup();
        assert_eq!(contexts.len(), 1, "{source}: {contexts:?}");
    }
}
