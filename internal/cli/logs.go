package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Darley-Wey/topsag-cli/v2/internal/config"
	"github.com/Darley-Wey/topsag-cli/v2/internal/logging"
	"github.com/spf13/cobra"
)

func (a *app) resolveLogOptions(cmd *cobra.Command, requireValidConfig bool) (logging.Options, error) {
	cfgPath := a.configPath()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		if requireValidConfig {
			return logging.Options{}, fmt.Errorf("load configuration %q: %w", cfgPath, err)
		}
		cfg = config.Defaults()
	}

	level := cfg.LogLevel
	format := cfg.LogFormat
	dir := cfg.LogDir
	file := ""
	maxDays := cfg.LogMaxDays
	stderr := false

	if v := strings.TrimSpace(os.Getenv("TOPSAG_LOG_LEVEL")); v != "" {
		level = v
	}
	if v := strings.TrimSpace(os.Getenv("TOPSAG_LOG_FORMAT")); v != "" {
		format = v
	}
	if v := strings.TrimSpace(os.Getenv("TOPSAG_LOG_DIR")); v != "" {
		dir = v
	}
	if v := strings.TrimSpace(os.Getenv("TOPSAG_LOG_FILE")); v != "" {
		file = v
	}
	if v := strings.TrimSpace(os.Getenv("TOPSAG_LOG_MAX_DAYS")); v != "" {
		days, err := strconv.Atoi(v)
		if err != nil || days < 0 || days > logging.MaxDaysLimit {
			return logging.Options{}, fmt.Errorf("TOPSAG_LOG_MAX_DAYS must be between 0 and %d", logging.MaxDaysLimit)
		}
		maxDays = days
	}
	if v := strings.TrimSpace(os.Getenv("TOPSAG_LOG_STDERR")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return logging.Options{}, fmt.Errorf("TOPSAG_LOG_STDERR must be true or false (got %q)", v)
		}
		stderr = b
	}

	if cmd != nil && cmd.Flags().Changed("log-level") {
		level = a.logLevel
	} else if a.logLevel != "" {
		level = a.logLevel
	}
	if cmd != nil && cmd.Flags().Changed("log-format") {
		format = a.logFormat
	} else if a.logFormat != "" {
		format = a.logFormat
	}
	if cmd != nil && cmd.Flags().Changed("log-file") {
		file = a.logFile
	} else if a.logFile != "" {
		file = a.logFile
	}
	if cmd != nil && cmd.Flags().Changed("log-stderr") {
		stderr = a.logStderr
	} else if a.logStderr {
		stderr = true
	}

	if dir != "" {
		dir = config.ExpandPath(dir)
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
	} else if file == "" {
		dir = logging.DefaultDir()
	}
	if file != "" {
		file = config.ExpandPath(file)
		if abs, err := filepath.Abs(file); err == nil {
			file = abs
		}
		dir = filepath.Dir(file)
	}

	opts := logging.Options{
		Level:   level,
		Format:  format,
		Dir:     dir,
		File:    file,
		MaxDays: maxDays,
		Stderr:  stderr,
		Now:     a.now,
	}
	if cmd != nil {
		opts.StderrWriter = cmd.ErrOrStderr()
		opts.OnFileError = func(err error) {
			if a.logHandle != nil && a.logHandle.StderrPaused() {
				return
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: could not write log file (%v); continuing without file logging.\n", err)
		}
	}
	return opts, nil
}

func (a *app) initLogging(cmd *cobra.Command) error {
	opts, err := a.resolveLogOptions(cmd, false)
	if err != nil {
		return err
	}
	h, err := logging.Setup(opts)
	if err != nil {
		return err
	}
	a.logHandle = h
	return nil
}

func (a *app) closeLogging() {
	if a.logHandle != nil {
		_ = a.logHandle.Close()
		a.logHandle = nil
	}
}

func (a *app) nowTime() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a *app) logsCommand() *cobra.Command {
	var showLines int
	var showAll bool
	var showDate string

	showRun := func(cmd *cobra.Command, _ []string) error {
		if showLines < 0 {
			return errors.New("--lines must be non-negative")
		}
		opts, err := a.resolveLogOptions(cmd, true)
		if err != nil {
			return err
		}
		path, exists, err := logging.ResolveReadFile(opts.Dir, opts.File, showDate, a.nowTime())
		if err != nil {
			return err
		}
		if !exists {
			fmt.Fprintf(cmd.ErrOrStderr(), "No log file found at %s\n", path)
			return nil
		}
		n := showLines
		if showAll {
			n = 0
		}
		lines, err := logging.ReadLastLines(path, n)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Log file: %s\n", path)
		for _, line := range lines {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), line); err != nil {
				return err
			}
		}
		return nil
	}

	root := &cobra.Command{
		Use:   "logs",
		Short: "Inspect, follow, or clear local diagnostic logs",
		Args:  cobra.NoArgs,
		RunE:  showRun,
	}

	var showDir bool
	pathCmd := &cobra.Command{
		Use:   "path",
		Short: "Print the active log file or directory path",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts, err := a.resolveLogOptions(cmd, true)
			if err != nil {
				return err
			}
			if showDir {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), opts.Dir)
				return err
			}
			target := opts.File
			if target == "" {
				target = logging.DailyFilePath(opts.Dir, a.nowTime())
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), target)
			return err
		},
	}
	pathCmd.Flags().BoolVar(&showDir, "dir", false, "Print the log directory instead of today's log file")

	showCmd := &cobra.Command{
		Use:   "show",
		Short: "Show recent entries from the latest or specified daily log file",
		Args:  cobra.NoArgs,
		RunE:  showRun,
	}
	showCmd.Flags().IntVarP(&showLines, "lines", "n", 100, "Number of trailing lines to show")
	showCmd.Flags().BoolVar(&showAll, "all", false, "Show the entire log file")
	showCmd.Flags().StringVar(&showDate, "date", "", "Select a specific daily log file (YYYY-MM-DD)")

	var tailLines int
	var noFollow bool
	tailCmd := &cobra.Command{
		Use:   "tail",
		Short: "Follow today's log file in real time",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if tailLines < 0 {
				return errors.New("--lines must be non-negative")
			}
			opts, err := a.resolveLogOptions(cmd, true)
			if err != nil {
				return err
			}
			if noFollow {
				path, exists, err := logging.ResolveReadFile(opts.Dir, opts.File, "", a.nowTime())
				if err != nil {
					return err
				}
				if !exists {
					fmt.Fprintf(cmd.ErrOrStderr(), "No log file found at %s\n", path)
					return nil
				}
				lines, err := logging.ReadLastLines(path, tailLines)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "Log file: %s\n", path)
				for _, line := range lines {
					if _, err := fmt.Fprintln(cmd.OutOrStdout(), line); err != nil {
						return err
					}
				}
				return nil
			}
			if opts.File != "" {
				fmt.Fprintf(cmd.ErrOrStderr(), "Following log file: %s\n", opts.File)
				return logging.FollowFile(cmd.Context(), opts.File, tailLines, cmd.OutOrStdout(), 0)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Following daily log files in: %s\n", opts.Dir)
			return logging.FollowDailyFile(cmd.Context(), opts.Dir, a.nowTime, tailLines, cmd.OutOrStdout(), 0)
		},
	}
	tailCmd.Flags().IntVarP(&tailLines, "lines", "n", 50, "Number of initial trailing lines to show")
	tailCmd.Flags().BoolVar(&noFollow, "no-follow", false, "Print trailing lines and exit without waiting for new entries")

	var beforeDays int
	clearCmd := &cobra.Command{
		Use:   "clear",
		Short: "Remove managed daily log files from the log directory",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if beforeDays < 0 {
				return errors.New("--before-days must be non-negative")
			}
			opts, err := a.resolveLogOptions(cmd, true)
			if err != nil {
				return err
			}
			if opts.File != "" {
				return errors.New("logs clear operates on the managed log directory and cannot be combined with --log-file or TOPSAG_LOG_FILE")
			}
			removed, err := logging.ClearDailyFiles(opts.Dir, beforeDays, a.nowTime())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed %d log file(s) from %s\n", removed, opts.Dir)
			return nil
		},
	}
	clearCmd.Flags().IntVar(&beforeDays, "before-days", 0, "Only remove log files older than N days (0 removes all managed daily logs)")

	root.AddCommand(pathCmd, showCmd, tailCmd, clearCmd)
	return root
}
