# Contributing

Bug reports and ideas are welcome. The code is not open source, so ask before you
change or run it: see [LICENSE](LICENSE). For a larger change, open an issue
first so we can agree on the approach.

1. Fork the repository and create a branch.
2. Make the change, with a test that fails without it.
3. Run `make check` (formatting, vet, tests) and `make race`.
4. Open a pull request that says what changed and why.

The tests use fake DNS servers on loopback, so they need neither internet nor
root. To include the Redis test, start Redis and run:

    LOCALDNS_TEST_REDIS=127.0.0.1:6379 go test ./...

To try your build without root: `make try`, then
`dig @127.0.0.1 -p 5300 example.com`.

By opening a pull request you confirm that the work is yours, and you allow the
owner of localdns to use, change, relicense and sell it without limit or payment.
Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md), and report vulnerabilities as described
in [SECURITY.md](SECURITY.md).
