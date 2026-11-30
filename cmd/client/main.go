package main

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"safe-storage/internal/api"
	"safe-storage/internal/client"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type commandIO struct {
	stdin  *os.File
	input  *bufio.Reader
	stdout io.Writer
	stderr io.Writer
}

// run returns 0 for success, 1 for command errors and 2 for an unknown or missing command.
func run(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	c := commandIO{stdin: stdin, input: bufio.NewReader(stdin), stdout: stdout, stderr: stderr}
	commands := map[string]func([]string) error{
		"register": c.register, "upload": c.upload, "download": c.download,
		"share": c.share, "list": c.list, "rotate": c.rotate, "revoke": c.revoke,
		"fingerprint": c.fingerprint, "pins": c.pins, "forget": c.forget,
	}
	if len(args) != 0 {
		if command := commands[args[0]]; command != nil {
			if err := command(args[1:]); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			return 0
		}
	}
	fmt.Fprintln(stderr, "Usage: client <register|upload|download|share|list|rotate|revoke|fingerprint|pins|forget> [options]")
	return 2
}

func commonFlags(fs *flag.FlagSet, env *client.Env, login *string) {
	dir := os.Getenv("SFS_DIR")
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, ".sfs")
		}
	}
	fs.StringVar(&env.ServerURL, "server", os.Getenv("SFS_SERVER"), "server URL")
	fs.StringVar(&env.Dir, "dir", dir, "local client data directory")
	fs.BoolVar(&env.AllowInsecure, "insecure", false, "allow HTTP on non-loopback hosts")
	fs.StringVar(login, "u", "", "login")
}

func (c *commandIO) parseFlags(name string, args []string, env *client.Env, login *string, extra func(*flag.FlagSet)) ([]string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	commonFlags(fs, env, login)
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if env.Dir == "" {
		return nil, errors.New("set -dir or SFS_DIR to the client data directory")
	}
	return fs.Args(), nil
}

func (c *commandIO) readPassword(prompt string, out *[]byte) error {
	fmt.Fprint(c.stderr, prompt)
	var password []byte
	var err error
	if term.IsTerminal(int(c.stdin.Fd())) {
		password, err = term.ReadPassword(int(c.stdin.Fd()))
		fmt.Fprintln(c.stderr)
	} else {
		password, err = c.input.ReadBytes('\n')
		trimmed := bytes.TrimRight(password, "\r\n")
		clear(password[len(trimmed):])
		password = trimmed
		if errors.Is(err, io.EOF) && len(password) != 0 {
			err = nil
		}
	}
	if err != nil {
		clear(password)
		return err
	}
	if len(password) == 0 {
		return errors.New("password is empty")
	}
	*out = password
	return nil
}

func confirmFunc(input *bufio.Reader, out io.Writer) client.ConfirmFunc {
	return func(login, fingerprint string) bool {
		fmt.Fprintf(out, "Identity fingerprint for %s: %s\nCompare it by phone or in person before trusting it. Type yes to continue: ", login, fingerprint)
		line, err := input.ReadString('\n')
		return (err == nil || errors.Is(err, io.EOF)) && strings.TrimRight(line, "\r\n") == "yes"
	}
}

func (c *commandIO) register(args []string) error {
	var env client.Env
	var login string
	rest, err := c.parseFlags("register", args, &env, &login, nil)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("register takes no positional arguments")
	}
	if err := client.ValidateLogin(login); err != nil {
		return err
	}
	var password, repeat []byte
	if err := c.readPassword("Password: ", &password); err != nil {
		return err
	}
	defer clear(password)
	if err := c.readPassword("Repeat password: ", &repeat); err != nil {
		return err
	}
	defer clear(repeat)
	if subtle.ConstantTimeCompare(password, repeat) != 1 {
		return errors.New("passwords differ")
	}
	return client.Register(&env, login, password)
}

func (c *commandIO) withSession(name string, args []string, extra func(*flag.FlagSet), body func(*client.Session, []string) error) error {
	var env client.Env
	var login string
	rest, err := c.parseFlags(name, args, &env, &login, extra)
	if err != nil {
		return err
	}
	if login == "" {
		return errors.New("-u is required")
	}
	if err := client.ValidateLogin(login); err != nil {
		return err
	}
	var password []byte
	if err := c.readPassword("Password: ", &password); err != nil {
		return err
	}
	var s client.Session
	err = client.OpenSession(&env, login, password, &s)
	clear(password)
	if err != nil {
		return err
	}
	defer s.Close()
	return body(&s, rest)
}

func splitRecipients(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	logins := strings.Split(raw, ",")
	for i := range logins {
		logins[i] = strings.TrimSpace(logins[i])
	}
	return logins
}

func parseFileID(args []string) (int64, error) {
	if len(args) != 1 {
		return 0, errors.New("expected one file ID")
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("file ID must be a positive integer")
	}
	return id, nil
}

func (c *commandIO) upload(args []string) error {
	var to string
	return c.withSession("upload", args, func(fs *flag.FlagSet) {
		fs.StringVar(&to, "to", "", "comma-separated recipient logins")
	}, func(s *client.Session, rest []string) error {
		if len(rest) != 1 {
			return errors.New("upload requires one input path")
		}
		var id int64
		if err := s.Upload(rest[0], splitRecipients(to), confirmFunc(c.input, c.stderr), &id); err != nil {
			return err
		}
		_, err := fmt.Fprintln(c.stdout, id)
		return err
	})
}

func (c *commandIO) download(args []string) error {
	var path string
	var overwrite bool
	return c.withSession("download", args, func(fs *flag.FlagSet) {
		fs.StringVar(&path, "o", "", "output path")
		fs.BoolVar(&overwrite, "f", false, "overwrite existing output")
	}, func(s *client.Session, rest []string) error {
		if path == "" {
			return errors.New("-o is required")
		}
		id, err := parseFileID(rest)
		if err != nil {
			return err
		}
		return s.Download(id, path, overwrite, confirmFunc(c.input, c.stderr))
	})
}

func (c *commandIO) share(args []string) error {
	var to string
	return c.withSession("share", args, func(fs *flag.FlagSet) {
		fs.StringVar(&to, "to", "", "comma-separated recipient logins")
	}, func(s *client.Session, rest []string) error {
		recipients := splitRecipients(to)
		if len(recipients) == 0 {
			return errors.New("-to is required")
		}
		id, err := parseFileID(rest)
		if err != nil {
			return err
		}
		return s.Share(id, recipients, confirmFunc(c.input, c.stderr))
	})
}

func (c *commandIO) list(args []string) error {
	return c.withSession("list", args, nil, func(s *client.Session, rest []string) error {
		if len(rest) != 0 {
			return errors.New("list takes no positional arguments")
		}
		var files []api.FileInfo
		if err := s.List(&files); err != nil {
			return err
		}
		for _, file := range files {
			created := time.Unix(file.CreatedAt, 0).UTC().Format(time.RFC3339)
			if _, err := fmt.Fprintf(c.stdout, "%d\t%s\t%d\t%s\n", file.FileID, file.OwnerLogin, file.SizeBytes, created); err != nil {
				return err
			}
		}
		return nil
	})
}

func (c *commandIO) rotate(args []string) error {
	return c.withSession("rotate", args, nil, func(s *client.Session, rest []string) error {
		if len(rest) != 0 {
			return errors.New("rotate takes no positional arguments")
		}
		return s.Rotate()
	})
}

func (c *commandIO) revoke(args []string) error {
	return c.withSession("revoke", args, nil, func(s *client.Session, rest []string) error {
		if len(rest) != 0 {
			return errors.New("revoke takes no positional arguments")
		}
		fmt.Fprintf(c.stderr, "Revocation is final. Type %s to confirm: ", s.Login)
		line, err := c.input.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if strings.TrimRight(line, "\r\n") != s.Login {
			return errors.New("revocation was not confirmed")
		}
		return s.Revoke()
	})
}

func (c *commandIO) fingerprint(args []string) error {
	return c.withSession("fingerprint", args, nil, func(s *client.Session, rest []string) error {
		if len(rest) != 0 {
			return errors.New("fingerprint takes no positional arguments")
		}
		var fp string
		s.Fingerprint(&fp)
		_, err := fmt.Fprintln(c.stdout, fp)
		return err
	})
}

func (c *commandIO) pins(args []string) error {
	var env client.Env
	var login string
	rest, err := c.parseFlags("pins", args, &env, &login, nil)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("pins takes no positional arguments")
	}
	var store client.PinStore
	if err := client.LoadPins(filepath.Join(env.Dir, "pins.json"), &store); err != nil {
		return err
	}
	for login, fingerprint := range store.Fingerprints() {
		if _, err := fmt.Fprintf(c.stdout, "%s\t%s\n", login, fingerprint); err != nil {
			return err
		}
	}
	return nil
}

func (c *commandIO) forget(args []string) error {
	var env client.Env
	var login string
	rest, err := c.parseFlags("forget", args, &env, &login, nil)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("forget requires one login")
	}
	if err := client.ValidateLogin(rest[0]); err != nil {
		return err
	}
	var store client.PinStore
	if err := client.LoadPins(filepath.Join(env.Dir, "pins.json"), &store); err != nil {
		return err
	}
	if err := store.Forget(rest[0]); err != nil {
		return err
	}
	_, err = fmt.Fprintln(c.stdout, "Verify the new fingerprint out of band before trusting this login again.")
	return err
}
