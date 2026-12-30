package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/bithubakkount/dns/internal/app"
)

const usage = `localdns: a local caching DNS resolver

Usage:
  localdns [flags]          run the resolver
  localdns doctor [flags]   test every step and say what is wrong
  localdns setup [flags]    choose about Tor and ad blocking
  localdns tor on|off       send lookups through Tor, or directly
  localdns block on|off     block ads and trackers, or do not

Flags:
`

func main() {
	args, command := os.Args[1:], "run"
	if len(args) > 0 {
		switch args[0] {
		case "run", "doctor", "setup", "tor", "block":
			command, args = args[0], args[1:]
		}
	}
	choice := ""
	if command == "tor" || command == "block" {
		if len(args) == 0 || args[0] != "on" && args[0] != "off" {
			exit(2, "usage: localdns %s on|off [--config file]", command)
		}
		choice, args = args[0], args[1:]
	}

	fs := flag.NewFlagSet("localdns", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	configPath := fs.String("config", "", "configuration file (default: the first standard location that exists, else built-in defaults)")
	port := fs.Int("port", 0, "DNS port, for this run only")
	httpPort := fs.Int("http-port", 0, "port for /stats and health checks, for this run only")
	tor := fs.Bool("tor", false, "send lookups through Tor, for this run only (--tor=false turns it off)")
	checkConfig := fs.Bool("check-config", false, "validate configuration and exit")
	fromInstaller := fs.Bool("from-installer", false, "used by the installer: leave out the instructions it takes care of")
	version := fs.Bool("version", false, "print version and exit")
	_ = fs.Parse(args)

	if *version {
		fmt.Println(app.Version)
		return
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q\n\n", fs.Arg(0))
		fs.Usage()
		os.Exit(2)
	}
	path := *configPath
	if path == "" {
		path = app.FindConfig()
	}

	if command == "setup" || command == "tor" || command == "block" {
		if path == "" {
			path = app.DefaultConfigPaths[0]
		}
		var err error
		switch command {
		case "setup":
			err = app.Setup(os.Stdin, os.Stdout, path, !*fromInstaller)
		case "tor":
			err = app.ChooseTor(os.Stdout, path, choice == "on", !*fromInstaller)
		case "block":
			err = app.ChooseBlocking(os.Stdout, path, choice == "on")
		}
		if errors.Is(err, os.ErrPermission) {
			exit(1, "%v (try again with sudo)", err)
		} else if err != nil {
			exit(1, "%v", err)
		}
		if !*fromInstaller {
			fmt.Println("Restart localdns to apply it. On macOS: sudo launchctl kickstart -k system/io.github.bithubakkount.localdns")
		}
		return
	}

	var overrides []func(*app.Config)
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "port":
			overrides = append(overrides, func(c *app.Config) { c.Listen.Port = *port })
		case "http-port":
			overrides = append(overrides, func(c *app.Config) { c.HTTP.Port = *httpPort })
		case "tor":
			overrides = append(overrides, func(c *app.Config) { c.Tor = *tor })
		}
	})
	cfg, err := app.LoadConfig(path, overrides...)
	if err != nil {
		exit(1, "config: %v", err)
	}
	if *checkConfig {
		fmt.Println("configuration OK")
		return
	}
	if command == "doctor" {
		if !app.Doctor(os.Stdout, cfg, path) {
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	srv, err := app.NewServer(cfg)
	if err != nil {
		exit(1, "startup: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		exit(1, "server: %v", err)
	}
}

func exit(code int, format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(code)
}
