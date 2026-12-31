package ai

import (
	"context"
	"sync"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

// AIServer owns the AI Copilot feature wiring for one api.Server.
type AIServer struct {
	srv      *api.Server
	registry *Registry
	exec     *Executor
	seedOnce sync.Once
}

func newID(prefix string) string { return ids.New(prefix) }

func decryptMessageContent(key []byte, messageID, ciphertext string) ([]byte, error) {
	return secure.Decrypt(key, ciphertext, messageContentAAD(messageID))
}

// Register wires the AI Copilot routes and startup seeding through
// api.Server.AddFeature. All AI routes are mounted under /api/v1 (which already
// applies session/token authentication and CSRF middleware).
func Register(s *api.Server) {
	if s == nil {
		return
	}
	a := &AIServer{srv: s, registry: NewRegistry(s)}
	a.exec = NewExecutor(s, a.registry)
	s.AddFeature(a.routes, a.start)
}

func (a *AIServer) routes(r chi.Router) {
	s := a.srv

	// Settings: GET is available to any logged-in user (provider summary only);
	// PATCH requires ai.manage.
	r.Get("/ai/settings", a.handleGetSettings)
	r.Patch("/ai/settings", s.Require(auth.PermAIManage, a.handlePatchSettings))

	// Providers: all require ai.manage.
	r.Get("/ai/providers", s.Require(auth.PermAIManage, a.handleListProviders))
	r.Post("/ai/providers", s.Require(auth.PermAIManage, a.handleCreateProvider))
	r.Put("/ai/providers", s.Require(auth.PermAIManage, a.handlePutProvider))
	r.Put("/ai/providers/{id}", s.Require(auth.PermAIManage, a.handleUpdateProvider))
	r.Delete("/ai/providers/{id}", s.Require(auth.PermAIManage, a.handleDeleteProvider))
	r.Post("/ai/providers/{id}/test", s.Require(auth.PermAIManage, a.handleTestProvider))

	// Conversations and messages: ai.use; ownership is enforced in handlers.
	r.Get("/ai/conversations", s.Require(auth.PermAIUse, a.handleListConversations))
	r.Post("/ai/conversations", s.Require(auth.PermAIUse, a.handleCreateConversation))
	r.Get("/ai/conversations/{id}", s.Require(auth.PermAIUse, a.handleGetConversation))
	r.Delete("/ai/conversations/{id}", s.Require(auth.PermAIUse, a.handleDeleteConversation))
	r.Post("/ai/conversations/{id}/messages", s.Require(auth.PermAIUse, a.handlePostMessage))

	// Knowledge base.
	r.Get("/ai/knowledge-docs", s.Require(auth.PermAIUse, a.handleListKnowledgeDocs))
	r.Post("/ai/knowledge-docs", s.Require(auth.PermAIManage, a.handleCreateKnowledgeDoc))
	r.Patch("/ai/knowledge-docs/{id}", s.Require(auth.PermAIManage, a.handlePatchKnowledgeDoc))
	r.Delete("/ai/knowledge-docs/{id}", s.Require(auth.PermAIManage, a.handleDeleteKnowledgeDoc))

	// Offline evals.
	r.Get("/ai/evals", s.Require(auth.PermAIManage, a.handleListEvals))
	r.Post("/ai/evals/run", s.Require(auth.PermAIManage, a.handleRunEval))

	// Feedback.
	r.Post("/ai/feedback", s.Require(auth.PermAIUse, a.handleCreateFeedback))

	// Cross-page JSON analysis endpoints (alert detail / host detail). They use
	// the same read-only ToolRegistry and local-rules/Provider pipeline and
	// return JSON rather than SSE.
	r.Post("/alerts/{id}/ai-analysis", s.Require(auth.PermAIUse, a.handleAlertAIAnalysis))
	r.Post("/hosts/{id}/ai-diagnosis", s.Require(auth.PermAIUse, a.handleHostAIDiagnosis))
}

func (a *AIServer) start(ctx context.Context) {
	if a == nil || a.srv == nil {
		return
	}
	// MICROMGR_AI_ENABLED is only an environment default / startup hint. The
	// effective switch is always ai.settings.enabled (default false).
	if a.srv.Cfg.AIEnabled && a.srv.Log != nil {
		a.srv.Log.Info("MICROMGR_AI_ENABLED is set as an environment hint; AI remains disabled until enabled via ai.settings (admin API)")
	}
	a.seedKnowledge(ctx)
}
