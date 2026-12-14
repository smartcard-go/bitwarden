package cli

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/spf13/cobra"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
)

func (a *App) gitCredentialCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "git-credential [get|store|erase]",
		Short: "read-only Git credential helper resolving HTTPS credentials from Bitwarden",
		Long: "Implements Git's credential helper protocol. Configure with:\n" +
			"  git config --global credential.helper 'bitwarden-client git-credential'\n" +
			"Only the 'get' operation performs lookups; 'store' and 'erase' are safe no-ops.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			op := "get"
			if len(args) == 1 {
				op = strings.ToLower(strings.TrimSpace(args[0]))
			}
			switch op {
			case "store", "erase":
				return nil
			case "get":
				return a.runGitCredentialGet(cmd.Context())
			default:
				return clierr.Usage("unknown git-credential operation %q (want get, store, or erase)", op)
			}
		},
	}
}

type gitCredInput struct {
	protocol string
	host     string
	path     string
	username string
}

func (a *App) runGitCredentialGet(ctx context.Context) error {
	in := parseGitCredentialInput(a.In)
	if in.host == "" {
		return nil
	}

	reqHostPort := strings.ToLower(in.host)
	reqHostOnly := reqHostPort
	if u, err := url.Parse("https://" + reqHostPort); err == nil && u.Hostname() != "" {
		reqHostOnly = strings.ToLower(u.Hostname())
	}

	resp, err := withAutoUnlock(ctx, a, func(rpcCtx context.Context) (*bitwardenv1.ListItemsResponse, error) {
		_, vc := a.clients()
		return vc.ListItems(rpcCtx, &bitwardenv1.ListItemsRequest{
			Type: bitwardenv1.CipherType_CIPHER_TYPE_LOGIN,
		})
	})
	if err != nil {
		return err
	}

	var best *bitwardenv1.ItemSummary
	bestScore := 0
	for _, it := range resp.Items {
		if in.username != "" && it.Username != "" && !strings.EqualFold(it.Username, in.username) {
			continue
		}
		score := scoreGitCredentialItem(it, in, reqHostPort, reqHostOnly)
		if score > bestScore {
			bestScore = score
			best = it
		}
	}
	if best == nil {
		return nil
	}

	detailResp, err := withAutoUnlock(ctx, a, func(rpcCtx context.Context) (*bitwardenv1.GetItemResponse, error) {
		_, vc := a.clients()
		return vc.GetItem(rpcCtx, &bitwardenv1.GetItemRequest{Query: best.Id})
	})
	if err != nil {
		return err
	}
	if detailResp.Item == nil || detailResp.Item.Login == nil {
		return nil
	}

	clean := strings.NewReplacer("\r", "", "\n", "")
	user := clean.Replace(detailResp.Item.Login.Username)
	pass := clean.Replace(detailResp.Item.Login.Password)
	if user == "" && pass == "" {
		return nil
	}
	if user != "" {
		if _, err := fmt.Fprintf(a.Out, "username=%s\n", user); err != nil {
			return err
		}
	}
	if pass != "" {
		if _, err := fmt.Fprintf(a.Out, "password=%s\n", pass); err != nil {
			return err
		}
	}
	return nil
}

func parseGitCredentialInput(r bufioReaderOrIO) gitCredInput {
	var in gitCredInput
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "protocol":
			in.protocol = strings.TrimSpace(v)
		case "host":
			in.host = strings.TrimSpace(v)
		case "path":
			in.path = strings.TrimSpace(v)
		case "username":
			in.username = strings.TrimSpace(v)
		}
	}
	return in
}

type bufioReaderOrIO = interface{ Read(p []byte) (int, error) }

func scoreGitCredentialItem(it *bitwardenv1.ItemSummary, in gitCredInput, reqHostPort, reqHostOnly string) int {
	best := 0
	for _, rawURI := range it.Uris {
		raw := strings.TrimSpace(rawURI)
		if raw == "" {
			continue
		}
		parseTarget := raw
		if !strings.Contains(parseTarget, "://") {
			parseTarget = "https://" + parseTarget
		}
		u, err := url.Parse(parseTarget)
		if err != nil || u.Hostname() == "" {
			continue
		}
		uHostPort := strings.ToLower(u.Host)
		uHostOnly := strings.ToLower(u.Hostname())

		var score int
		switch {
		case uHostPort == reqHostPort:
			score = 12
		case uHostOnly == reqHostOnly:
			score = 10
		default:
			continue
		}

		if in.protocol != "" && strings.Contains(raw, "://") && strings.EqualFold(u.Scheme, in.protocol) {
			score += 2
		}
		if in.path != "" && u.Path != "" && u.Path != "/" {
			inPath := "/" + strings.TrimPrefix(in.path, "/")
			uPath := "/" + strings.TrimPrefix(u.Path, "/")
			if strings.HasPrefix(inPath, uPath) {
				score += 4
			}
		}
		if in.username != "" && strings.EqualFold(it.Username, in.username) {
			score += 20
		}
		if score > best {
			best = score
		}
	}

	if best == 0 && (strings.EqualFold(it.Name, reqHostPort) || strings.EqualFold(it.Name, reqHostOnly)) {
		best = 5
		if in.username != "" && strings.EqualFold(it.Username, in.username) {
			best += 20
		}
	}
	return best
}
