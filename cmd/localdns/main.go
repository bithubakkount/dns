package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/bithubakkount/dns/internal/app"
)

const usage = `localdns: a local caching DNS resolver

Usage:
  localdns [flags]          run the resolver
  localdns doctor [flags]   test every step and say what is wrong
  localdns setup [flags]    choose about Tor and ad blocking
  localdns tor on|off       send lookups through Tor, or directly
  localdns tor install      set up the Tor that came with the downloaded installer; it stays off
  localdns tor remove       undo that
  localdns block on|off     block ads and trackers, or do not
  localdns dnssec on|off    check signatures here, or leave it to the provider
  localdns lists            show the block lists
  localdns lists add|remove <https address or file>
  localdns remember <time>  keep answers at least this long, such as 1h
  localdns activity         show how lookups were answered
  localdns activity on|off  also count them per website, or do not
  localdns usage            show memory, processor, disk and internet use
  localdns status [--json]  show whether it runs and how it is set up

On macOS, once installed (with sudo):
  localdns start [service]  start it and use it, for example for "Wi-Fi"
  localdns stop             go back to the previous DNS servers and stop it
  localdns restart          apply changed settings
  localdns forget           clear all remembered answers
  localdns uninstall        put your previous DNS back and remove localdns, the app and
                            all settings

Flags:
`

func main() {
	args, command := os.Args[1:], "run"
	if len(args) > 0 {
		switch args[0] {
		case "run", "doctor", "setup", "tor", "block", "dnssec", "lists", "status", "start", "stop", "restart", "remember", "activity", "forget", "usage", "uninstall":
			command, args = args[0], args[1:]
		}
	}
	choice := ""
	if command == "tor" && len(args) > 0 && (args[0] == "install" || args[0] == "remove") {
		command, args = "tor-"+args[0], args[1:]
	}
	if command == "tor" || command == "block" || command == "dnssec" {
		if len(args) == 0 || args[0] != "on" && args[0] != "off" {
			exit(2, "usage: localdns %s on|off [--config file]", command) // also install and remove for tor
		}
		choice, args = args[0], args[1:]
	}

	operand := ""
	switch {
	case command == "lists" && len(args) > 0 && !strings.HasPrefix(args[0], "-"):
		if len(args) < 2 || args[0] != "add" && args[0] != "remove" {
			exit(2, "usage: localdns lists [add|remove <https address or file>]")
		}
		choice, operand, args = args[0], args[1], args[2:]
	case command == "remember":
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			exit(2, "usage: localdns remember <time, such as 1h>")
		}
		choice, operand, args = "set", args[0], args[1:]
	case command == "activity" && len(args) > 0 && !strings.HasPrefix(args[0], "-"):
		if args[0] != "on" && args[0] != "off" {
			exit(2, "usage: localdns activity [on|off]")
		}
		choice, args = args[0], args[1:]
	case command == "start" && len(args) > 0 && !strings.HasPrefix(args[0], "-"):
		operand, args = args[0], args[1:]
	}

	fs := flag.NewFlagSet("localdns", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
		fmt.Fprint(fs.Output(), app.DonationNote)
	}
	configPath := fs.String("config", "", "configuration file (default: the first standard location that exists, else built-in defaults)")
	port := fs.Int("port", 0, "DNS port, for this run only")
	httpPort := fs.Int("http-port", 0, "port for /stats and health checks, for this run only")
	tor := fs.Bool("tor", false, "send lookups through Tor, for this run only (--tor=false turns it off)")
	asJSON := fs.Bool("json", false, "with status: print JSON")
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

	if command == "setup" || command == "tor" || command == "block" || choice != "" {
		if path == "" {
			path = app.DefaultConfigPaths[0]
		}
		var err error
		switch command {
		case "setup":
			err = app.Setup(os.Stdin, os.Stdout, path, !*fromInstaller)
		case "tor":
			err = app.ChooseTor(os.Stdout, path, choice == "on", !*fromInstaller)
		case "lists":
			change := app.AddBlockList
			if choice == "remove" {
				change = app.RemoveBlockList
			}
			if err = change(path, operand); err == nil {
				fmt.Printf("Saved in %s\n", path)
			}
		case "remember":
			if err = app.SetRemember(path, operand); err == nil {
				fmt.Printf("Saved in %s: answers are kept for at least %s\n", path, operand)
			}
		case "activity":
			if err = app.SetSwitch(path, "record_names", choice == "on"); err == nil {
				fmt.Printf("Saved in %s: counting per website is %s\n", path, choice)
			}
		case "dnssec":
			if err = app.SetSwitch(path, "dnssec", choice == "on"); err == nil {
				fmt.Printf("Saved in %s: checking signatures is %s\n", path, choice)
			}
		case "block":
			err = app.ChooseBlocking(os.Stdout, path, choice == "on")
		}
		if errors.Is(err, os.ErrPermission) {
			exit(1, "%v (try again with sudo)", err)
		} else if err != nil {
			exit(1, "%v", err)
		}
		if !*fromInstaller {
			fmt.Println("To apply it: sudo localdns restart")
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
	if err != nil && command == "uninstall" { // a broken settings file must not prevent it
		cfg, err = app.LoadConfig("")
	}
	if err != nil {
		exit(1, "config: %v", err)
	}
	if *checkConfig {
		fmt.Println("configuration OK")
		return
	}
	switch command {
	case "lists":
		for _, l := range cfg.BlockLists {
			fmt.Println(l)
		}
		return
	case "status":
		app.PrintStatus(os.Stdout, app.GetStatus(cfg), *asJSON)
		return
	case "usage":
		app.PrintUsage(os.Stdout, app.GetStatus(cfg))
		return
	case "activity":
		app.PrintActivity(os.Stdout, app.GetStatus(cfg))
		return
	case "start", "stop", "restart", "forget", "uninstall", "tor-install", "tor-remove":
		mac, err := app.NewMac(os.Stdout)
		if err != nil {
			exit(1, "%v", err)
		}
		if os.Geteuid() != 0 {
			exit(1, "this needs sudo: sudo localdns %s", strings.Replace(command, "-", " ", 1))
		}
		switch command {
		case "start":
			err = mac.Start(cfg, operand)
		case "stop":
			err = mac.Stop(cfg)
		case "restart":
			err = mac.Restart(cfg)
		case "forget":
			err = mac.Forget()
		case "uninstall":
			err = mac.Uninstall(cfg)
		case "tor-install":
			err = mac.InstallTor()
		case "tor-remove":
			err = mac.RemoveTor(cfg)
		}
		if err != nil {
			exit(1, "%v", err)
		}
		return
	}
	if command == "doctor" {
		if !app.Doctor(os.Stdout, cfg, path) {
			os.Exit(1)
		}
		return
	}

	// For people who run it by hand. The background service has no terminal, so
	// its log stays clean.
	if st, err := os.Stderr.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprint(os.Stderr, app.DonationNote)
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
