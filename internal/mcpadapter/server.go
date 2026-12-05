package mcpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hishamkaram/delegation-layer-gateway/internal/appversion"
	"github.com/hishamkaram/delegation-layer-gateway/internal/config"
	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/httpguard"
	"github.com/hishamkaram/delegation-layer-gateway/internal/identity"
	"github.com/hishamkaram/delegation-layer-gateway/internal/observability"
)

const serverInstructions = "Select a device explicitly. An unrestricted profile permits an absolute_path or absolute_path_base64 for filesystem browsing and cwd selection with normal OS symlink semantics. A workspace profile uses approved workspace and automatic OS temporary scope IDs with relative_path. Base64 selectors preserve unusual Unix names for file reads and device cwd. File access requires both task:dispatch and task:read. Inspect Native capabilities as dated advice; Native owns execution choices and defaults. Prepare using a stable request_id, selection and native_options with an explicit positive budget duration or unlimited; retain the returned operation ID before confirmation. For a follow-up, use prepare_continuation with the saved predecessor operation handle, explicit device_id and a stable new request_id; supply overrides.budget explicitly for each new turn; omitted selection, brief and other overrides inherit the saved Native task. Confirm the returned successor with dispatch_task. Native task history, details, status, events, logs and results can also be read by device and task ID without creating a Gateway operation; this selector grants no mutation authority. Read the closed Native catalog for context, provider, capability, workspace, checkpoint, team and schedule metadata. Use reply_to_task or steer_task only with a saved attributed operation and stable message_id. Reuse the same request or operation identity after uncertainty, never create replacement work. Historical project_alias tools remain available for old handles. Accepted results and confirmed execution closure are separate. Same device account is one trust boundary; a scope is not an OS sandbox."

type Options struct {
	Filesystem    FilesystemTools
	Registry      Registry
	Operations    Operations
	Presence      Presence
	Workspaces    WorkspaceTools
	Authenticator Authenticator
	Recorder      Recorder
	ResourceURL   string
	Issuer        string
	Timeout       time.Duration
	Now           func() time.Time
}
type Adapter struct {
	responseBudget  *responseByteBudget
	discoveryCharge int64
	registeredTools []*mcp.Tool
	options         Options
	server          *mcp.Server
	handler         http.Handler
	metadataURL     string
	limits          *httpguard.RateLimits
}

func New(options Options) (*Adapter, error) {
	resource, err := config.HTTPSURL(options.ResourceURL)
	if err != nil || resource.Path != "/mcp" {
		return nil, config.ErrInvalid
	}
	if _, err = config.HTTPSURL(options.Issuer); err != nil {
		return nil, config.ErrInvalid
	}
	if options.Registry == nil || options.Operations == nil || options.Presence == nil || options.Authenticator == nil || options.Now == nil || options.Timeout <= 0 || options.Timeout > 305*time.Second {
		return nil, config.ErrInvalid
	}
	limits, err := httpguard.NewRateLimits(10, 20, 4096, 2*time.Minute, options.Now)
	if err != nil {
		return nil, err
	}
	// SDK diagnostics may include protocol values. Only the separately owned
	// allowlisted audit/metrics path may write application observability.
	quiet := slog.New(slog.NewJSONHandler(io.Discard, nil))
	// Older versions require batches; this boundary admits one RPC per HTTP request.
	server := mcp.NewServer(&mcp.Implementation{Name: "delegation-layer-gateway", Version: appversion.Current}, &mcp.ServerOptions{Logger: quiet, Instructions: serverInstructions, SupportedProtocolVersions: []string{"2026-07-28", "2025-11-25", "2025-06-18"}})
	adapter := &Adapter{options: options, server: server, metadataURL: resource.Scheme + "://" + resource.Host + "/.well-known/oauth-protected-resource/mcp", limits: limits}
	if err = errors.Join(adapter.registerTools(), adapter.registerFilesystemTools(), adapter.registerModelTools(), adapter.registerNativeReadTools(), adapter.registerInteractionTools()); err != nil {
		return nil, err
	}
	catalog, err := json.Marshal(struct {
		Tools        []*mcp.Tool `json:"tools"`
		Instructions string      `json:"instructions"`
	}{adapter.registeredTools, serverInstructions})
	if err != nil {
		return nil, fmt.Errorf("encode immutable MCP metadata: %w", err)
	}
	adapter.discoveryCharge = int64(len(catalog))
	adapter.responseBudget = newResponseBudget(adapter.discoveryCharge)
	if adapter.responseBudget.ordinaryLimit <= 0 {
		return nil, config.ErrInvalid
	}
	// The composition guard owns exact public Host/Origin checks, including behind
	// a loopback reverse proxy. See Handler's required security precondition.
	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: quiet, MaxRequestBodyBytes: maxRequestBodyBytes, PropagateRequestCancellation: true, DisableLocalhostProtection: true})
	adapter.handler = auth.RequireBearerToken(adapter.verifyToken, &auth.RequireBearerTokenOptions{ResourceMetadataURL: adapter.metadataURL})(adapter.limitHTTP(transport))
	return adapter, nil
}

// Handler requires a TLS/Host/Origin/body/concurrency guard from server
// composition. Authentication is never optional for the MCP endpoint itself.
func (a *Adapter) Handler() http.Handler { return a.handler }

func (a *Adapter) verifyToken(ctx context.Context, raw string, _ *http.Request) (*auth.TokenInfo, error) {
	verified, err := a.options.Authenticator.AuthenticateToken(ctx, raw)
	if err != nil {
		var failure *identity.Error
		if errors.As(err, &failure) && (failure.Code == identity.InvalidToken || failure.Code == identity.PrincipalRevoked) {
			return nil, auth.ErrInvalidToken
		}
		return nil, errors.New("identity_unavailable")
	}
	scopes := make([]string, 0, len(verified.Actor.Scopes))
	for _, scope := range verified.Actor.Scopes {
		if scope.IsTask() {
			scopes = append(scopes, string(scope))
		}
	}
	if len(scopes) == 0 {
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{UserID: string(verified.Actor.Principal), Scopes: scopes, Expiration: verified.ExpiresAt}, nil
}

func (a *Adapter) limitHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		info := auth.TokenInfoFromContext(request.Context())
		if !a.admitHTTPRate(writer, info) {
			return
		}

		framing := singleMessage(writer, request)
		if framing != framingAdmitted {
			if a.options.Recorder != nil {
				if framing == framingOversized {
					a.options.Recorder.Record(observability.Event{Code: observability.ResourceDenied, Principal: domain.PrincipalID(info.UserID)})
				}
				a.options.Recorder.Record(observability.Event{Code: observability.MCPToolErrorReady, Principal: domain.PrincipalID(info.UserID)})
			}
			return
		}
		scope, admitted := a.reserveHTTPResponse(writer, request)
		if !admitted {
			return
		}

		// Pinned SDK stateless Close joins handlers after response serialization and
		// write; this defer therefore retains the charge even across HTTPcancel.
		defer scope.close()
		request = request.WithContext(context.WithValue(request.Context(), responseScopeKey{}, scope))
		next.ServeHTTP(writer, request)
	})
}

func (a *Adapter) admitHTTPRate(writer http.ResponseWriter, info *auth.TokenInfo) bool {
	if info == nil || !a.limits.Allow(info.UserID) {
		if a.options.Recorder != nil {
			principal := domain.PrincipalID("")
			if info != nil && domain.Token(info.UserID) == nil {
				principal = domain.PrincipalID(info.UserID)
			}
			a.options.Recorder.Record(observability.Event{Code: observability.ResourceDenied, Principal: principal})
		}
		writer.Header().Set("Retry-After", "1")
		http.Error(writer, "resource_limit", http.StatusTooManyRequests)
		return false
	}
	return true
}

func (a *Adapter) reserveHTTPResponse(writer http.ResponseWriter, request *http.Request) (*responseScope, bool) {
	rawBytes, protectedInitial := maxRequestBodyBytes, false
	if body, ok := request.Body.(replayBody); ok {
		rawBytes, protectedInitial = body.Size, body.protectedInitial
	}
	scope, err := a.responseBudget.scope(6*int64(rawBytes)+responseFramingMargin+a.discoveryCharge, protectedInitial)
	if err != nil {
		writer.Header().Set("Retry-After", "1")
		http.Error(writer, "response_capacity_unavailable", http.StatusTooManyRequests)
		return nil, false
	}
	return scope, true
}

type resourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

func (a *Adapter) Metadata() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			writer.Header().Set("Allow", "GET, HEAD")
			http.Error(writer, "method_not_allowed", http.StatusMethodNotAllowed)
			return
		}
		data, err := json.Marshal(resourceMetadata{Resource: a.options.ResourceURL, AuthorizationServers: []string{a.options.Issuer}, ScopesSupported: []string{string(domain.InventoryRead), string(domain.TaskDispatch), string(domain.TaskRead), string(domain.TaskCancel), "offline_access"}, BearerMethodsSupported: []string{"header"}})
		if err != nil {
			http.Error(writer, "internal_error", http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "no-store")
		if request.Method == http.MethodHead {
			return
		}
		if _, err = writer.Write(data); err != nil {
			return
		} // The peer can no longer receive a response.
	})
}

func (a *Adapter) actorWithMode(request *mcp.CallToolRequest, scopes []domain.Scope, all bool) (domain.Actor, *ToolError, string) {
	if request == nil || request.Extra == nil || request.Extra.TokenInfo == nil {
		return domain.Actor{}, &ToolError{Code: "unauthenticated"}, a.challenge("invalid_token", "Authentication required", scopes)
	}
	info := request.Extra.TokenInfo
	if info.Expiration.IsZero() || !a.options.Now().Before(info.Expiration) {
		return domain.Actor{}, &ToolError{Code: "unauthenticated"}, a.challenge("invalid_token", "Access token expired", scopes)
	}
	actor := domain.Actor{Principal: domain.PrincipalID(info.UserID)}
	for _, scope := range info.Scopes {
		typed := domain.Scope(scope)
		if typed.Validate() == nil {
			actor.Scopes = append(actor.Scopes, typed)
		}
	}
	if actor.Validate() != nil {
		return domain.Actor{}, &ToolError{Code: "unauthenticated"}, a.challenge("invalid_token", "Authentication required", scopes)
	}
	matched := 0
	for _, scope := range scopes {
		if actor.Scopes.Has(scope) {
			matched++
		}
	}
	if (all && matched == len(scopes)) || (!all && matched > 0) {
		return actor, nil, ""
	}
	return actor, &ToolError{Code: "forbidden"}, a.challenge("insufficient_scope", "Required scope is missing", scopes)
}

func (a *Adapter) challenge(code, description string, scopes []domain.Scope) string {
	requested := make([]string, 0, len(scopes)+1)
	for _, value := range scopes {
		requested = append(requested, string(value))
	}
	// offline_access is an authorization-server acquisition hint, never a
	// required resource-token permission. Clients keep refresh-token custody.
	if code == "invalid_token" {
		requested = append(requested, "offline_access")
	}
	scope := strings.Join(requested, " ")
	return fmt.Sprintf("Bearer resource_metadata=%q, error=%q, error_description=%q, scope=%q", a.metadataURL, code, description, scope)
}
