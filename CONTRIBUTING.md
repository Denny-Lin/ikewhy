# Contributing to ikewhy

Bug reports, results from gateways that we have not tested, and pull requests are welcome.

## Report a problem

Open an issue with the output of `-v`, the brand and version of the other gateway, and its
phase 1 settings if you know them. Take out public addresses, names and passwords first.
Please send code as a pull request, not in an issue, because only a pull request
asks you to sign the agreement below.

## Send a change

1. For anything bigger than a small fix, open an issue first, so that no work is wasted.
2. Keep it small: Python 3.9 or later, standard library only, one file.
3. Add a test that fails without your change, and run `python3 -m unittest`.
4. Open a pull request, and say how you tested it and on which gateway.
5. Send only what you wrote yourself. Do not copy code from other projects, even open source
   ones. If you think it is needed, ask in an issue first.

Test only on gateways that you own or are allowed to test.

## Contributor License Agreement

Before your first pull request can be merged, you need to agree to the
[Contributor License Agreement](CLA.md). A comment on the pull request will show you how.
You do this once, unless the agreement changes.

In short: you keep your copyright. The public version that your change is merged into is
under the GPL, and that version stays under the GPL. You also allow the owner of the project,
and anyone who takes it over later, to use your change under other terms, including commercial
ones and in versions that are not public, without asking again. The agreement also covers
patents of yours that your change would infringe. This helps to pay for the work on the
project. This is only a summary; the agreement itself is what counts.

If your employer may own what you write, ask them first. If they want to sign themselves, or
if you are under 18, open an issue before you send code.
