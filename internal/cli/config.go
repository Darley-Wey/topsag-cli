package cli

import (
	"fmt"
	"path/filepath"

	"github.com/Darley-Wey/topsag-cli/v2/internal/config"
	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
)

func (a *app) configPath() string {
	path := config.ExpandPath(a.path)
	if absolute, err := filepath.Abs(path); err == nil {
		return absolute
	}
	return path
}

func (a *app) configCommand() *cobra.Command {
	show := func(cmd *cobra.Command, _ []string) error {
		path := a.configPath()
		cfg, err := config.Load(path)
		if err != nil {
			return a.configReadError(err)
		}
		values := config.Settings(cfg)
		if len(cfg.Hosts) > 0 {
			values["hosts"] = cfg.Hosts
		}
		b, err := toml.Marshal(values)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Configuration: %s\n", path)
		_, err = cmd.OutOrStdout().Write(b)
		return err
	}
	root := &cobra.Command{Use: "config", Short: "Inspect or persist connection settings without logging in", Args: cobra.NoArgs, RunE: a.wrapRunE(show)}
	root.AddCommand(&cobra.Command{Use: "show", Short: "Show saved settings, defaults, and asset aliases", Args: cobra.NoArgs, RunE: a.wrapRunE(show)})
	root.AddCommand(&cobra.Command{Use: "path", Short: "Print the selected configuration file path", Args: cobra.NoArgs, RunE: a.wrapRunE(func(cmd *cobra.Command, _ []string) error {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), a.configPath())
		return err
	})})
	root.AddCommand(&cobra.Command{Use: "get KEY", Short: "Read a connection setting", Long: "Supported settings: " + config.SettingKeys, Args: cobra.ExactArgs(1), RunE: a.wrapRunE(func(cmd *cobra.Command, args []string) error {
		key, err := config.SettingKey(args[0])
		if err != nil {
			return err
		}
		cfg, err := config.Load(a.configPath())
		if err != nil {
			return a.configReadError(err)
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), config.Settings(cfg)[key])
		return err
	})})
	root.AddCommand(&cobra.Command{Use: "set KEY VALUE", Short: "Validate and save one connection setting", Long: "Supported settings: " + config.SettingKeys + ".\nChanges are saved immediately without connecting; existing asset aliases are preserved.", Example: "  topsag config set domain bastion.example.com\n  topsag config set legacy_tls true\n  topsag config set username alice\n  topsag config set log_level info", Args: cobra.ExactArgs(2), RunE: a.wrapRunE(func(cmd *cobra.Command, args []string) error {
		path := a.configPath()
		key, value, err := config.Set(path, args[0], args[1])
		if err != nil {
			return err
		}
		a.log().Info("config setting updated", "key", key)
		fmt.Fprintf(cmd.OutOrStdout(), "Saved %s = %v\nConfiguration: %s\n", key, value, path)
		if key == "base_url" || key == "username" {
			fmt.Fprintf(cmd.OutOrStdout(), "Credentials are scoped to the bastion URL and username. Log in for this configuration:\n  %s\n", a.command("login"))
		}
		return nil
	})})
	return root
}
