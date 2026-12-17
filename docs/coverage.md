# Test coverage

How vcrd measures which of its code the tests run, and what is expected of a pull request.
REQUIREMENTS §11 states the requirement; `CONTRIBUTING.md` will link this page.

## Policy

Write tests for the code you add or change. A test should check what the code must do,
not just help with the coverage score. Coverage shows which code ran, not that the code
is right. Bear in mind that "if you didn't test it, it doesn't work."

Reviewers keep an eye on test coverage and may ask for more tests before merging. Coverage
is not a binary gate for a pull request: there isn't a precisely-defined bar for coverage
and we're not trying to get to 100% just for the sake of hitting a number.

## Measuring

```bash
make coverage
```

This target runs the tests of both crates under cargo-llvm-cov, at the version the Makefile pins.
It prints a table of each file's regions, functions and lines, how many no test ran, and a
total, and writes the table to [`docs/coverage-summary.txt`](coverage-summary.txt). The
HTML report, `target/llvm-cov/html/index.html`, shows each source file with the number of
times each line ran, and marks the regions that did not run.

The first run builds cargo-llvm-cov into `target/tools` and adds the `llvm-tools`
component to the toolchain `rust-toolchain.toml` specifies. `make clean-build` removes the
HTML report and the instrumented build.

**Before each pull request**, run `make coverage` and commit `docs/coverage-summary.txt`
with your changes. Reviewers then see, in the pull request's diff of that file, how each
file's coverage changed and the coverage of each new file. To compare any two commits, run
`make coverage` in a checkout of each.

On every pull request and every push to `main`, CI's `coverage` job runs `make coverage`
and puts its own table in the job's summary.

## What the figures count

- One build of the workspace, with every feature on.
- The code in `vcrd-core/src` and `vcrd-cli/src`. A file's own `#[cfg(test)]` module
  counts with the file, and raises that file's figures.
- Code the integration tests reach by running the `vcrd` binary, as well as code they call
  directly. The integration tests themselves, under `tests/`, do not count, and neither do
  the dependencies.
- Regions are finer than lines: a line can run while a region on it, such as the error
  path of a `?`, does not. Branch coverage needs a nightly toolchain, so the table's
  branch columns do not show counts for branches.
