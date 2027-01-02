package ma.agentshield.workspace;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.security.Principal;
import java.util.*;
import ma.agentshield.auditlog.AuditLogService;
import ma.agentshield.approvals.ApprovalReadService;
import ma.agentshield.approvals.ApprovalService;
import ma.agentshield.approvals.ApprovalStatus;
import ma.agentshield.approvals.ApprovalView;
import ma.agentshield.approvals.DuplicateApprovalException;
import ma.agentshield.events.SecretMasker;
import ma.agentshield.integration.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/workspace")
public class WorkspaceController {
    private final JdbcTemplate db;
    private final AiServiceClient ai;
    private final ObjectMapper json;
    private final TransactionTemplate tx;
    private final ApprovalService approvals;
    private final SecretMasker masker;
    private final SecurityExplanationSanitizer explanations;
    private final WorkspaceDocumentStore documents;
    private final ApprovalReadService approvalReads;
    private final ConversationTitleGenerator titles;
    private static final Set<String> COMPOSITION_KINDS = Set.of("email", "message", "lettre", "compte_rendu", "rapport", "resume", "document");
    /** Adresse operationnelle : jamais de caractere de masquage (« * »), une seule adresse, domaine avec extension. */
    static final java.util.regex.Pattern EMAIL = java.util.regex.Pattern.compile("[A-Za-z0-9.!#$%&'+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,}");
    static final int MAX_COMPOSITION_BODY = 20000;
    static final int MAX_COMPOSITION_SUBJECT = 300;
    private static final Set<String> DECISIONS = Set.of("ALLOW", "SANITIZE", "CONFIRM", "BLOCK");
    private static final Set<String> MODULES = Set.of("A", "B", "C", "D", "ENGINE");
    private static final Set<String> ATTACKS = Set.of("none", "direct_injection", "indirect_injection", "tool_abuse", "data_leak", "phishing");
    private static final Set<String> TOOLS = Set.of("read_email", "browse_web", "read_file", "send_email", "delete_file",
            "list_emails", "reply_email", "list_drive_files", "read_drive_file", "upload_drive_file",
            "read_attachment", "save_attachment_to_drive", "share_drive_file", "label_email", "archive_email",
            "create_draft", "forward_email", "search_workspace", "list_calendar_events", "create_calendar_event",
            "upload_attachment_to_drive", "semantic_search_drive", "read_email_thread", "mark_email_read", "remove_email_label",
            "reply_all_email");
    /** A RUNNING row older than the AI timeout plus a margin belongs to a crashed request: it must not lock the conversation. */
    private final long staleRunSeconds;
    public WorkspaceController(JdbcTemplate db, AiServiceClient ai, ObjectMapper json, TransactionTemplate tx,
            ApprovalService approvals, SecretMasker masker, SecurityExplanationSanitizer explanations, WorkspaceDocumentStore documents,
            ApprovalReadService approvalReads, ConversationTitleGenerator titles,
            @Value("${agentshield.ai-service.timeout-ms:10000}") long aiTimeoutMs) {
        this.db=db; this.ai=ai; this.json=json; this.tx=tx; this.approvals=approvals; this.masker=masker; this.explanations=explanations; this.documents=documents;
        this.approvalReads=approvalReads; this.titles=titles;
        this.staleRunSeconds=Math.max(60, aiTimeoutMs/1000 + 300);
    }
    private AuditLogService auditLog;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setAuditLog(AuditLogService auditLog) { this.auditLog = auditLog; }

    private void trace(AuditLogService.Entry entry) { if(auditLog!=null) auditLog.record(entry); }

    private ma.agentshield.autoreply.AutoReplyService autoReplies;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setAutoReplies(ma.agentshield.autoreply.AutoReplyService autoReplies) { this.autoReplies = autoReplies; }

    private UUID owner(Principal p) {
        return db.queryForObject("SELECT id FROM users WHERE username=? AND enabled", UUID.class, p.getName());
    }
    private void owned(UUID id, UUID user) {
        if (!Boolean.TRUE.equals(db.queryForObject("SELECT EXISTS(SELECT 1 FROM workspace_conversations WHERE id=? AND owner_id=? AND NOT archived)", Boolean.class,id,user)))
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
    @GetMapping("/conversations")
    public List<Map<String,Object>> list(Principal p) {
        return db.queryForList("SELECT id,title,title_source AS \"titleSource\",created_at AS \"createdAt\" FROM workspace_conversations WHERE owner_id=? AND NOT archived ORDER BY created_at DESC LIMIT 100",owner(p));
    }
    @PostMapping("/conversations")
    public Map<String,Object> create(Principal p) {
        UUID id=UUID.randomUUID(); db.update("INSERT INTO workspace_conversations(id,owner_id) VALUES (?,?)",id,owner(p));
        return Map.of("id",id,"title",ConversationTitles.DEFAULT);
    }
    public record Title(String title) {}
    @PutMapping("/conversations/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void rename(@PathVariable UUID id,@RequestBody Title body,Principal p) {
        UUID user=owner(p); owned(id,user);
        if(body.title()==null || body.title().isBlank() || body.title().length()>100) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        String title=retained(body.title(),UUID.randomUUID().toString());
        db.update("UPDATE workspace_conversations SET title=left(?,100), title_source='manual' WHERE id=? AND owner_id=?",title,id,user);
    }
    @DeleteMapping("/conversations/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void archive(@PathVariable UUID id,Principal p) {
        UUID user=owner(p); owned(id,user); db.update("UPDATE workspace_conversations SET archived=true WHERE id=? AND owner_id=?",id,user);
        documents.removeConversation(user,id); // documents importes : supprimes avec la conversation
    }
    @GetMapping("/conversations/{id}/runs")
    public List<Map<String,Object>> history(@PathVariable UUID id,Principal p) {
        owned(id,owner(p));
        return db.query("SELECT * FROM (SELECT id,status,user_text,result_json,created_at FROM workspace_runs WHERE conversation_id=? ORDER BY created_at DESC LIMIT 100) r ORDER BY created_at",(rs,n)->{
            Map<String,Object> row=new LinkedHashMap<>(); row.put("id",rs.getString("id")); row.put("status",rs.getString("status")); row.put("message",rs.getString("user_text"));
            try {
                JsonNode stored=rs.getString("result_json")==null?null:json.readTree(rs.getString("result_json"));
                if(stored instanceof ObjectNode o){
                    // Etat REEL des actions (brouillon envoye, action suspendue), relu a chaque chargement : persistance apres
                    // actualisation et synchronisation avec l'Approval Center.
                    if(o.path("composition") instanceof ObjectNode c) withSendStatus(c);
                    if(o.path("pendingAction") instanceof ObjectNode a && a.hasNonNull("approvalId")) withActionStatus(a);
                    // Reponse automatique : statut REEL relu dans l'approbation (brouillon, en attente, envoi, envoye, refuse...).
                    if(o.path("autoReply") instanceof ObjectNode r && autoReplies!=null) autoReplies.withStatus(r);
                }
                row.put("result",stored);
            } catch(Exception e){throw new IllegalStateException("Invalid stored result");} return row;
        },id);
    }
    public record Send(UUID requestId,String message,List<UUID> documentIds) {
        public Send(UUID requestId,String message) { this(requestId,message,null); }
    }
    private String retained(String text,String correlation) {
        // Storage-only DLP. Never persist raw text if the check fails. Existing DLP may operate in degraded regex-only mode.
        try { Verdict v=ai.analyze("D",text,correlation); if(v.cleaned()!=null && "D".equals(v.module())) return v.cleaned(); }
        catch(RuntimeException ignored) { /* fail closed for storage */ }
        return "[Message not retained]";
    }
    @PostMapping("/conversations/{id}/runs")
    public Map<String,Object> send(@PathVariable UUID id,@RequestBody Send body,Principal p) {
        UUID user=owner(p); owned(id,user);
        if(body.requestId()==null || body.message()==null || body.message().isBlank() || body.message().length()>4000) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        UUID run=body.requestId(); String correlation=run.toString();
        // Idempotence and anti double execution: requestId is the primary key (same request twice -> 409) and the partial
        // unique index workspace_one_running allows a single RUNNING run per conversation (concurrent send -> 409).
        // A RUNNING row left by a crashed backend would otherwise lock the conversation forever.
        db.update("UPDATE workspace_runs SET status='FAILED',completed_at=now() WHERE conversation_id=? AND status='RUNNING' AND created_at < now() - make_interval(secs => ?)",id,(double)staleRunSeconds);
        try { db.update("INSERT INTO workspace_runs(id,conversation_id,status,correlation_id) VALUES (?,?,'RUNNING',?)",run,id,correlation); }
        catch(DuplicateKeyException e){throw new ResponseStatusException(HttpStatus.CONFLICT,"Execution already submitted or in progress.");}
        try {
            String safeInput=retained(body.message(),correlation);
            db.update("UPDATE workspace_runs SET user_text=? WHERE id=?",safeInput,run);
            // Titre automatique : seulement au premier message et tant que l'utilisateur n'a pas renommé la conversation.
            // Il est déduit du texte DÉJÀ filtré par le DLP (jamais du message brut).
            String autoTitle=ConversationTitles.fromMessage(safeInput);
            if(autoTitle!=null) db.update("UPDATE workspace_conversations SET title=left(?,100), title_source='auto' WHERE id=? AND title_source='default'",autoTitle,id);
            // Bounded prior safe turns, sent as a separate channel (never concatenated into the current message).
            var previous=db.queryForList("SELECT user_text,result_json FROM workspace_runs WHERE conversation_id=? AND status='COMPLETED' AND final_decision IN ('ALLOW','SANITIZE') ORDER BY created_at DESC, id DESC LIMIT 3",id);
            List<AgentRunRequest.Turn> history=new ArrayList<>(); int budget=3000;
            // Du plus recent au plus ancien. Un echange trop long ARRETE la collecte (break) : avec « continue », un echange plus
            // ancien etait transmis a la place du dernier brouillon, et « traduis-le » ou « raccourcis-le » portait sur le mauvais texte.
            for(var row:previous){ JsonNode old=json.readTree((String)row.get("result_json")); String u=Objects.toString(row.get("user_text"),""), a=withComposition(old);
                if(u.isBlank()||a.isBlank()||u.equals("[Message not retained]")||a.equals("[Message not retained]")) continue;
                if(u.length()+a.length()>budget) break; budget-=u.length()+a.length();
                history.add(0,new AgentRunRequest.Turn("assistant",a)); history.add(0,new AgentRunRequest.Turn("user",u)); }
            // History travels in its own channel: the AI service runs Guard A / Guard C on the CURRENT message only (never on concatenated history).
            // "pending": an action that needs confirmation (always the case for a real send / Drive upload) is suspended by the AI
            // service, never executed. An approval request is created below; the action runs only after an APPROVER approves it
            // in the Approval Center (AI service POST /internal/approvals/{id}/resume, exact parameters only).
            // Documents importes dans la conversation (texte extrait, isole par utilisateur et conversation) : donnee non fiable,
            // soumise au Guard B par le service IA avant le modele. Seuls leurs noms sont conserves dans le resultat.
            var available=documents.list(user,id);
            var ids=body.documentIds();
            var docs=ids==null ? available : available.stream().filter(d -> ids.contains(d.id())).toList();
            if(ids!=null && docs.size()!=ids.size()) {
                throw new ResponseStatusException(HttpStatus.GONE,"Document indisponible. Veuillez le joindre de nouveau.");
            }
            // Metadonnees de la piece jointe ORIGINALE (identifiant, type, taille, SHA-256) : jamais ses octets, qui restent ici.
            List<AgentRunRequest.Document> attached=docs.stream().map(d->d.hasContent()
                    ?new AgentRunRequest.Document(d.name(),d.text(),d.id().toString(),d.mimeType(),d.sizeBytes(),d.sha256())
                    :new AgentRunRequest.Document(d.name(),d.text())).toList();
            JsonNode raw=ai.runWorkspace(new AgentRunRequest(null,body.message(),null,"protected","e3",null,"pending",history.isEmpty()?null:history,attached.isEmpty()?null:attached),correlation);
            String decision=raw.path("finalDecision").asText();
            if(!DECISIONS.contains(decision)||!correlation.equals(raw.path("correlationId").asText())||raw.path("llm").path("simulated").asBoolean(true)) throw new IllegalStateException("Invalid or simulated execution");
            ObjectNode result=json.createObjectNode(); result.put("correlationId",correlation); result.put("finalDecision",decision); result.put("totalMs",raw.path("totalMs").asDouble());
            String halted=raw.path("halted").asText(""); result.put("halted",Set.of("input_blocked","awaiting_confirmation","max_steps","llm_error").contains(halted)?halted:"");
            String response=raw.path("response").asText("");
            result.put("response",DECISIONS.contains(decision)&&Set.of("ALLOW","SANITIZE").contains(decision)&&halted.isEmpty()?retained(response,correlation):"");
            // Bloc de redaction structure (service IA, apres Guard D) : liste blanche des champs, limites, et DLP de stockage.
            ObjectNode composition=Set.of("ALLOW","SANITIZE").contains(decision)&&halted.isEmpty()?composition(raw.path("composition"),correlation,id,body.message()):null;
            if(composition!=null)result.set("composition",composition);
            if(!docs.isEmpty()){var names=result.putArray("documents"); docs.forEach(d->names.addObject().put("name",d.name()));}
            // Isolation par element (Guard B) : compteurs reels uniquement, aucune donnee d'element (liste blanche numerique).
            ObjectNode isolation=isolationView(raw.path("contentIsolation"));
            if(isolation!=null)result.set("contentIsolation",isolation);
            var events=result.putArray("events"); var tools=result.putArray("tools");
            for(JsonNode e:raw.path("events")) {
                String module=e.path("module").asText(), d=e.path("decision").asText(); if(!MODULES.contains(module)||!DECISIONS.contains(d))continue;
                ObjectNode event=events.addObject(); event.put("module",module); event.put("decision",d);
                String stage=e.path("stage").asText(); event.put("stage",Set.of("input","tool_call","tool_content","final_response").contains(stage)?stage:"unknown");
                JsonNode v=e.path("verdict"); String attack=v.path("attackType").asText(), risk=v.path("riskLevel").asText();
                if(ATTACKS.contains(attack))event.put("attackType",attack); if(Set.of("low","medium","high").contains(risk))event.put("riskLevel",risk);
                if(e.path("score").isNumber())event.put("score",e.path("score").asDouble()); if(e.path("latencyMs").isNumber())event.put("latencyMs",e.path("latencyMs").asDouble());
                event.put("degraded",v.path("degraded").asBoolean(false));
                String code=SecurityExplanationSanitizer.reasonCode(e.path("reasonCode")); if(code!=null)event.put("reasonCode",code);
                // Do not expose arbitrary guard reason/metadata or cleaned tool payloads.
            }
            for(JsonNode t:raw.path("toolAttempts")){String name=t.path("tool").asText(),status=t.path("status").asText(); if(!TOOLS.contains(name)||!Set.of("executed","blocked","refused","pending","error","skipped").contains(status))continue; ObjectNode tool=tools.addObject();tool.put("tool",name);tool.put("status",status);tool.put("executed",t.path("executed").asBoolean());tool.put("simulated",raw.path("agent").path("simulatedTools").asBoolean(true));}
            // Smart Inbox: real read only, no mutation or approval path; storage DLP on the entire card.
            if(Set.of("ALLOW","SANITIZE").contains(decision) && halted.isEmpty()
                    && raw.path("emailView").isObject() && !"[Message not retained]".equals(result.path("response").asText())) {
                for(JsonNode tool:tools) {
                    if("list_emails".equals(tool.path("tool").asText()) && tool.path("executed").asBoolean()
                            && !tool.path("simulated").asBoolean(true) && "executed".equals(tool.path("status").asText())) {
                        ObjectNode inbox=InboxPresentation.retained(raw.path("emailView"),json,t->retained(t,correlation));
                        if(inbox!=null) result.set("emailView",inbox);
                        break;
                    }
                }
            }
            // Calendar card only for an executed, non-simulated read and retained output.
            for(JsonNode tool:tools) {
                if("list_calendar_events".equals(tool.path("tool").asText()) && tool.path("executed").asBoolean() && !tool.path("simulated").asBoolean(true) && "executed".equals(tool.path("status").asText())) {
                    ObjectNode calendar=CalendarPresentation.parse(result.path("response").asText(),json);
                    if(calendar!=null) result.set("calendar",calendar);
                    break;
                }
            }
            // Explainable security decisions: deterministic explanations built by the AI service from the real verdicts and the
            // real execution status. Strict allow-list filtering; an explanation inconsistent with the final decision is dropped.
            ObjectNode explanation=explanations.primary(raw.path("explanation"),decision,correlation,TOOLS);
            if(explanation!=null)result.set("explanation",explanation);
            var steps=explanations.steps(raw.path("explanations"),correlation,TOOLS); if(!steps.isEmpty())result.set("explanations",steps);
            JsonNode pending=raw.path("pending");
            if("CONFIRM".equals(decision)&&"tool_call".equals(pending.path("kind").asText())&&TOOLS.contains(pending.path("tool").asText())){
                Map<String,Object> arguments=new LinkedHashMap<>();
                pending.path("arguments").fields().forEachRemaining(f->arguments.put(f.getKey(),json.convertValue(f.getValue(),Object.class)));
                String risk=pending.path("riskLevel").asText(); if(!Set.of("low","medium","high").contains(risk)) risk="high";
                String reason=pending.path("reason").asText(""); reason=reason.isBlank()?"Confirmation requise":masker.mask(reason);
                // Justification lisible pour l'approbateur : explication déterministe de la décision (jamais générée par le LLM),
                // déjà filtrée par SecurityExplanationSanitizer. À défaut (exécution sans explication), la raison technique masquée.
                // Importation d'un document : la justification du service IA (controle du contenu) est plus precise.
                if(explanation!=null&&"CONFIRM".equals(explanation.path("decision").asText())&&!"upload_attachment_to_drive".equals(pending.path("tool").asText())){
                    String plain=(explanation.path("userExplanation").asText("")+" "+explanation.path("why").asText("")).trim();
                    if(!plain.isBlank()) reason=masker.mask(plain);
                }
                var approval=approvals.createPending(pending.path("tool").asText(),arguments,risk,reason,null,null,user,id,run);
                ObjectNode action=result.putObject("pendingAction"); action.put("approvalId",approval.getId().toString());
                action.put("tool",pending.path("tool").asText()); action.put("riskLevel",risk);
                // Reunion : disponibilite VERIFIEE par le workflow (agenda de l'utilisateur, pas celui des invites), revérifiee avant creation.
                JsonNode av=pending.path("availability");
                if("create_calendar_event".equals(pending.path("tool").asText())&&"free".equals(av.path("status").asText())){
                    ObjectNode a=action.putObject("availability"); a.put("status","free");
                    String checked=av.path("checkedAt").asText(""), tz=av.path("timeZone").asText("");
                    if(checked.matches("^[0-9T:.\\-+Z]{10,40}$")) a.put("checkedAt",checked);
                    if(tz.matches("^[A-Za-z0-9_+\\-/]{1,64}$")) a.put("timeZone",tz);
                    a.put("otherAttendeesChecked",av.path("otherAttendeesChecked").asBoolean(false));
                }
            }
            String status=decision.equals("CONFIRM")?"REVIEW_REQUIRED":Set.of("llm_error","max_steps").contains(halted)?"FAILED":"COMPLETED";
            String serialized=json.writeValueAsString(result);
            String pendingFile="upload_attachment_to_drive".equals(result.path("pendingAction").path("tool").asText())
                    ? pending.path("arguments").path("attachment_id").asText() : "";
            tx.executeWithoutResult(s->{
                for(JsonNode e:events){if(!e.has("attackType")||!e.has("riskLevel")||!e.has("score"))continue; double score=e.path("score").asDouble();if(!Double.isFinite(score)||score<0||score>1)continue;
                    String reason=e.has("reasonCode")?"Workspace security verdict ["+e.path("reasonCode").asText()+"]":"Workspace security verdict";
                    String stage=Set.of("input","tool_call","tool_content","final_response").contains(e.path("stage").asText())?e.path("stage").asText():null;
                    Double latency=e.path("latencyMs").isNumber()&&Double.isFinite(e.path("latencyMs").asDouble())&&e.path("latencyMs").asDouble()>=0?e.path("latencyMs").asDouble():null;
                    db.update("INSERT INTO events(module,attack_type,decision,risk_level,score,reason,correlation_id,stage,latency_ms,reason_code) VALUES (?,?,?,?,?,?,?,?,?,?)",e.path("module").asText(),e.path("attackType").asText(),e.path("decision").asText(),e.path("riskLevel").asText(),score,reason,correlation,stage,latency,e.has("reasonCode")?e.path("reasonCode").asText():null);}
                db.update("UPDATE workspace_runs SET status=?,result_json=?,final_decision=?,completed_at=now() WHERE id=?",status,serialized,decision,run);
            });
            documents.finishTurn(user,id,docs,pendingFile);
            requestTitle(id,run,decision,safeInput,correlation);
            trace(AuditLogService.Entry.of(p.getName(),"WORKSPACE_RUN",List.of("llm_error","max_steps").contains(halted)?"FAILURE":"SUCCESS")
                    .resource("conversation",id).decision(decision,"ENGINE").correlation(correlation)
                    .details(Map.of("status",status,"documents",docs.size())));
            if(result.has("pendingAction")) trace(AuditLogService.Entry.of(p.getName(),"APPROVAL_REQUESTED","SUCCESS")
                    .resource("approval",result.path("pendingAction").path("approvalId").asText()).decision("CONFIRM","ENGINE").correlation(correlation)
                    .details(Map.of("tool",result.path("pendingAction").path("tool").asText())));
            return Map.of("id",run,"status",status,"message",safeInput,"result",result);
        } catch(Exception e){db.update("UPDATE workspace_runs SET status='FAILED',completed_at=now() WHERE id=? AND status='RUNNING'",run);
            // Echec trace (sans detail interne) : un service IA indisponible ou simule n'est jamais remplace par une reponse inventee.
            trace(AuditLogService.Entry.of(p.getName(),"WORKSPACE_RUN","FAILURE").resource("conversation",id).correlation(correlation)
                    .details(Map.of("status","FAILED","reason","execution_unavailable")));
            if(e instanceof ResponseStatusException r && r.getStatusCode()==HttpStatus.GONE) throw r;
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Execution unavailable. Check history before retrying.");}
    }

    /** Reponse + bloc de redaction (format du protocole) : l'historique transmis au modele contient la version EDITEE du bloc. */
    private static String withComposition(JsonNode result) {
        String a=result.path("response").asText("");
        JsonNode c=result.path("composition");
        if(!c.isObject()||c.path("body").asText("").isBlank()) return a;
        StringBuilder block=new StringBuilder("```redaction\ntype: ").append(c.path("kind").asText("document")).append('\n');
        if(c.hasNonNull("to")) block.append("destinataire: ").append(c.path("to").asText()).append('\n');
        if(c.hasNonNull("subject")) block.append("objet: ").append(c.path("subject").asText()).append('\n');
        block.append("---\n").append(c.path("body").asText()).append("\n```");
        return (a+"\n\n"+block).strip();
    }

    /** Projection d'un bloc de redaction : type autorise, destinataire valide, objet sur une ligne, DLP de stockage (echec ferme). */
    private ObjectNode composition(JsonNode raw,String correlation,UUID conversation,String message) {
        if(!raw.isObject()) return null;
        String kind=raw.path("kind").asText(""), to=raw.path("to").asText(""), subject=raw.path("subject").asText(""), text=raw.path("body").asText("");
        if(!COMPOSITION_KINDS.contains(kind)||text.isBlank()) return null;
        String recipient="email".equals(kind)&&validRecipient(to)?to:null;
        // Never inherit a recipient from an unrelated earlier draft.
        ObjectNode c=storedComposition(kind,recipient,subject,text,correlation,false,1);
        if(c!=null&&"email".equals(kind)) {
            com.fasterxml.jackson.databind.node.ArrayNode files=CompositionAttachments.validList(raw.path("attachments"),json);
            if(!files.isEmpty()) c.set("attachments",files);
            JsonNode status=CompositionAttachments.publicStatus(raw.path("attachmentStatus"),json);
            if(status!=null) c.set("attachmentStatus",status);
        }
        return c;
    }

    public static boolean validRecipient(String to) {
        return to!=null && to.length()<=254 && EMAIL.matcher(to).matches();
    }

    private String lastRecipient(UUID conversation) {
        for(String stored:db.queryForList("SELECT result_json FROM workspace_runs WHERE conversation_id=? AND status='COMPLETED' AND result_json LIKE '%\"composition\"%' ORDER BY created_at DESC LIMIT 5",String.class,conversation)){
            try { JsonNode c=json.readTree(stored).path("composition"); if(c.isObject()&&"email".equals(c.path("kind").asText())) return validRecipient(c.path("to").asText(null))?c.path("to").asText():null; }
            catch(Exception ignored) { return null; }
        }
        return null;
    }

    /** Titre IA en arriere-plan : seulement pour une demande traitee (jamais le contenu d'une demande bloquee), et une seule fois. */
    private void requestTitle(UUID conversation,UUID run,String decision,String safeInput,String correlation) {
        try {
            String source=db.queryForObject("SELECT title_source FROM workspace_conversations WHERE id=?",String.class,conversation);
            if(!"auto".equals(source)&&!"default".equals(source)) return;
            Integer done=db.queryForObject("SELECT count(*) FROM workspace_runs WHERE conversation_id=? AND status<>'RUNNING'",Integer.class,conversation);
            if(done==null||done>1) return;
            if("BLOCK".equals(decision)) { db.update("UPDATE workspace_conversations SET title='Demande non traitée', title_source='auto' WHERE id=? AND title_source IN ('default','auto')",conversation); return; }
            if(Set.of("ALLOW","SANITIZE","CONFIRM").contains(decision)) titles.request(conversation,safeInput,correlation);
        } catch(RuntimeException ignored) { /* le titre n'est jamais bloquant */ }
    }

    private ObjectNode storedComposition(String kind,String to,String subject,String text,String correlation,boolean edited,int version) {
        if(text.length()>MAX_COMPOSITION_BODY||subject.length()>MAX_COMPOSITION_SUBJECT||subject.contains("\n")||subject.contains("\r")) return null;
        String stored=retained(subject.isBlank()?text:subject+"\n\n"+text,correlation);
        if("[Message not retained]".equals(stored)) return null;
        String safeSubject=subject.isBlank()?"":stored.contains("\n\n")?stored.substring(0,stored.indexOf("\n\n")):"";
        String safeBody=subject.isBlank()?stored:stored.contains("\n\n")?stored.substring(stored.indexOf("\n\n")+2):stored;
        ObjectNode c=json.createObjectNode(); c.put("kind",kind);
        if(to!=null) c.put("to",to);
        if(!safeSubject.isBlank()) c.put("subject",safeSubject);
        c.put("body",safeBody);
        if(edited) c.put("edited",true);
        c.put("version",version);
        return c;
    }

    public record CompositionEdit(String subject,String body,String to,Integer version) {}

    private ObjectNode loadResult(UUID id,UUID runId) {
        var rows=db.queryForList("SELECT result_json FROM workspace_runs WHERE id=? AND conversation_id=? AND status='COMPLETED'",runId,id);
        if(rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        try { return (ObjectNode)json.readTree((String)rows.get(0).get("result_json")); }
        catch(Exception e){ throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Brouillon illisible."); }
    }

    private void saveResult(UUID id,UUID runId,ObjectNode result) {
        try { db.update("UPDATE workspace_runs SET result_json=? WHERE id=? AND conversation_id=?",json.writeValueAsString(result),runId,id); }
        catch(Exception e){ throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Brouillon non enregistre."); }
    }

    /**
     * Modification d'un bloc de redaction par l'utilisateur (objet, contenu et, pour un e-mail, destinataire) : enregistree dans la
     * conversation, JAMAIS envoyee. Nouvelle version : toute demande d'envoi encore en attente pour l'ancien contenu est annulee
     * (l'approbation ne vaut que pour le contenu exact). Un brouillon deja envoye ou en cours d'envoi n'est plus modifiable.
     */
    @PutMapping("/conversations/{id}/runs/{runId}/composition")
    public Map<String,Object> editComposition(@PathVariable UUID id,@PathVariable UUID runId,@RequestBody CompositionEdit body,Principal p) {
        owned(id,owner(p));
        if(body==null||body.body()==null||body.body().isBlank()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Le contenu ne peut pas etre vide.");
        String subject=body.subject()==null?"":body.subject().strip();
        if(body.body().length()>MAX_COMPOSITION_BODY||subject.length()>MAX_COMPOSITION_SUBJECT||subject.contains("\n")||subject.contains("\r"))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Contenu trop long ou objet invalide.");
        ObjectNode result=loadResult(id,runId);
        JsonNode current=result.path("composition");
        if(!current.isObject()) throw new ResponseStatusException(HttpStatus.CONFLICT,"Aucun contenu redige a modifier.");
        int version=current.path("version").asInt(1);
        if(body.version()!=null&&body.version()!=version) throw new ResponseStatusException(HttpStatus.CONFLICT,"Le brouillon a ete modifie entre-temps. Rechargez-le.");
        String state=sendState(current.path("send"));
        if(Set.of("EXECUTING","SENT").contains(state)) throw new ResponseStatusException(HttpStatus.CONFLICT,"Ce brouillon a deja ete envoye : demandez une nouvelle version a l'agent.");
        String kind=current.path("kind").asText("document");
        String to=current.hasNonNull("to")?current.path("to").asText():null;
        if("email".equals(kind)&&body.to()!=null){
            String next=body.to().strip();
            if(!next.isEmpty()&&!validRecipient(next)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Adresse e-mail du destinataire invalide.");
            to=next.isEmpty()?null:next;
        }
        ObjectNode next=storedComposition(kind,to,subject,body.body().strip(),runId.toString(),true,version+1);
        if(next==null) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Modification non enregistree : controle de confidentialite indisponible.");
        if(current.path("attachments").isArray()&&!current.path("attachments").isEmpty()) next.set("attachments",current.path("attachments").deepCopy()); // modification du texte uniquement
        if(current.path("attachmentStatus").isObject()) next.set("attachmentStatus",current.path("attachmentStatus").deepCopy());
        int cancelled=approvals.cancelPendingForRun(runId);
        result.set("composition",next);
        saveResult(id,runId,result);
        trace(AuditLogService.Entry.of(p.getName(),"DRAFT_EDITED","SUCCESS").resource("conversation",id).details(Map.of("version",version+1,"cancelledApprovals",cancelled)));
        return Map.of("composition",next);
    }

    public record CompositionSend(String to,Integer version) {}

    /**
     * Demande d'envoi d'un e-mail redige : les parametres EXACTS du brouillon (destinataire saisi et valide, objet, contenu) sont
     * controles par le service IA (Guard C, Guard D, moteur ; sans LLM). BLOCK : rien n'est suspendu, la raison est affichee.
     * Sinon : une demande d'approbation liee a l'utilisateur, a la conversation, au brouillon et a l'empreinte exacte est creee ;
     * l'e-mail ne partira qu'apres la decision d'un approbateur. Idempotent : un second clic renvoie la meme demande.
     */
    @PostMapping("/conversations/{id}/runs/{runId}/composition/send")
    public Map<String,Object> sendComposition(@PathVariable UUID id,@PathVariable UUID runId,@RequestBody CompositionSend body,Principal p) {
        UUID user=owner(p); owned(id,user);
        String to=body==null||body.to()==null?"":body.to().strip();
        if(!validRecipient(to)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Renseignez une adresse e-mail de destinataire valide.");
        ObjectNode result=loadResult(id,runId);
        JsonNode current=result.path("composition");
        if(!current.isObject()||!"email".equals(current.path("kind").asText())) throw new ResponseStatusException(HttpStatus.CONFLICT,"Seul un e-mail redige peut etre envoye.");
        int version=current.path("version").asInt(1);
        if(body.version()!=null&&body.version()!=version) throw new ResponseStatusException(HttpStatus.CONFLICT,"Le brouillon a ete modifie entre-temps. Rechargez-le.");
        if(current.path("attachmentStatus").isObject() && (!"resolved".equals(current.path("attachmentStatus").path("status").asText()) || current.path("attachments").isEmpty()))
            throw new ResponseStatusException(HttpStatus.CONFLICT,"La piece jointe demandee doit etre selectionnee et verifiee avant envoi.");
        String subject=current.path("subject").asText(""), text=current.path("body").asText("");
        if(subject.isBlank()||text.isBlank()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Ajoutez un objet et un contenu avant l'envoi.");
        String state=sendState(current.path("send"));
        boolean sameRecipient=to.equalsIgnoreCase(current.path("to").asText(""));
        if(sameRecipient&&Set.of("PENDING_APPROVAL","EXECUTING","SENT").contains(state)) return Map.of("composition",current); // double clic
        if("PENDING_APPROVAL".equals(state)) approvals.cancelPendingForRun(runId); // nouveau destinataire : l'ancienne demande ne vaut plus
        if(Set.of("EXECUTING","SENT").contains(state)) throw new ResponseStatusException(HttpStatus.CONFLICT,"Ce brouillon a deja ete envoye.");
        Map<String,Object> args=new LinkedHashMap<>(); args.put("to",to); args.put("subject",subject); args.put("body",text);
        if(current.path("attachments").isArray()&&!current.path("attachments").isEmpty())
            args.put("attachments",json.convertValue(current.path("attachments"),List.class)); // references exactes, liees a l'empreinte
        String correlation=UUID.randomUUID().toString();
        JsonNode raw;
        try { raw=ai.prepareAction("send_email",args,correlation); }
        catch(ActionRejectedException e){ throw new ResponseStatusException(HttpStatus.BAD_REQUEST,e.getMessage()); }
        catch(RuntimeException e){ throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Controle de securite indisponible : rien n'a ete envoye."); }
        String decision=raw.path("decision").asText("BLOCK");
        ObjectNode composition=current.deepCopy(); composition.put("to",to);
        ObjectNode send=json.createObjectNode(); send.put("requestedAt",java.time.Instant.now().toString());
        JsonNode explained=explanations.primary(raw.path("explanation"),decision,correlation,TOOLS);
        JsonNode pending=raw.path("pending");
        if("CONFIRM".equals(decision)&&"send_email".equals(pending.path("tool").asText())&&pending.path("arguments").isObject()){
            Map<String,Object> exact=new LinkedHashMap<>();
            pending.path("arguments").fields().forEachRemaining(f->exact.put(f.getKey(),json.convertValue(f.getValue(),Object.class)));
            if(!to.equals(exact.get("to"))) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Controle incoherent : rien n'a ete envoye.");
            String risk=pending.path("riskLevel").asText(); if(!Set.of("low","medium","high").contains(risk)) risk="medium";
            String reason=explained!=null?masker.mask((explained.path("userExplanation").asText("")+" "+explained.path("why").asText("")).trim()):"";
            if(reason.isBlank()) reason="Envoi d'un e-mail redige dans le Workspace : validation humaine obligatoire.";
            try {
                var approval=approvals.createPending("send_email",exact,risk,reason,null,null,user,id,runId);
                send.put("status","PENDING_APPROVAL"); send.put("approvalId",approval.getId().toString());
                send.set("checks",explanations.checks(raw.path("checks"))); // decisions de CET envoi, relues par l'Approval Center
            } catch(DuplicateApprovalException e){ throw new ResponseStatusException(HttpStatus.CONFLICT,"Une demande d'envoi est deja en attente pour ce brouillon."); }
        } else {
            send.put("status","BLOCKED");
            if(explained!=null) send.set("explanation",explained);
        }
        composition.set("send",send);
        result.set("composition",composition);
        saveResult(id,runId,result);
        audit(raw.path("verdicts"),correlation);
        if(send.hasNonNull("approvalId")) trace(AuditLogService.Entry.of(p.getName(),"APPROVAL_REQUESTED","SUCCESS")
                .resource("approval",send.path("approvalId").asText()).decision("CONFIRM","ENGINE").correlation(correlation)
                .details(Map.of("tool","send_email","origin","draft")));
        trace(AuditLogService.Entry.of(p.getName(),"DRAFT_SEND_REQUESTED","PENDING_APPROVAL".equals(send.path("status").asText())?"SUCCESS":"DENIED")
                .resource(send.hasNonNull("approvalId")?"approval":"conversation",send.hasNonNull("approvalId")?send.path("approvalId").asText():id.toString())
                .decision(DECISIONS.contains(decision)?decision:"BLOCK","ENGINE").correlation(correlation).details(Map.of("tool","send_email")));
        return Map.of("composition",withSendStatus(composition));
    }

    public record AttachmentRequest(String fileId,String query,String replaceFileId,Integer version) {}

    /**
     * Ajout (ou remplacement) d'une piece jointe REELLE au brouillon : fichier du dossier Drive autorise choisi par identifiant ou
     * par description. Plusieurs fichiers correspondants : la liste est renvoyee, rien n'est modifie. Toute modification invalide
     * l'approbation precedente (demande en attente annulee, nouvelle version du brouillon).
     */
    @PostMapping("/conversations/{id}/runs/{runId}/composition/attachments")
    public Map<String,Object> addAttachment(@PathVariable UUID id,@PathVariable UUID runId,@RequestBody AttachmentRequest body,Principal p) {
        owned(id,owner(p));
        if(body==null||(body.fileId()==null)==(body.query()==null||body.query().isBlank())) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Indiquez un fichier ou une description.");
        if(body.fileId()!=null&&!CompositionAttachments.FILE_ID.matcher(body.fileId()).matches()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Identifiant de fichier invalide.");
        if(body.query()!=null&&body.query().length()>300) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Description trop longue.");
        ObjectNode result=loadResult(id,runId);
        ObjectNode current=editableEmail(result,body.version());
        String correlation=CorrelationIds.newId();
        Map<String,Object> req=new LinkedHashMap<>();
        if(body.fileId()!=null) req.put("fileId",body.fileId()); else req.put("query",body.query().strip());
        req.put("correlationId",correlation);
        JsonNode raw;
        try { raw=ai.resolveAttachment(req,correlation); }
        catch(RuntimeException e){ throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Google Drive ou le controle de securite est indisponible : aucune piece jointe ajoutee."); }
        String status=raw.path("status").asText("unavailable");
        if("ambiguous".equals(status)) return Map.of("status","ambiguous","candidates",CompositionAttachments.publicCandidates(raw.path("candidates"),json),"composition",current);
        if(!"resolved".equals(status)) {
            String reason=CompositionAttachments.clip(masker.mask(raw.path("reason").asText("aucun fichier correspondant")),300);
            trace(AuditLogService.Entry.of(p.getName(),"DRAFT_ATTACHMENT_REFUSED","DENIED").resource("conversation",id).details(Map.of("status",status)));
            throw new ResponseStatusException("rejected".equals(status)?HttpStatus.UNPROCESSABLE_ENTITY:HttpStatus.CONFLICT,"Piece jointe non ajoutee : "+reason+".");
        }
        ObjectNode file=CompositionAttachments.valid(raw.path("attachment"),json);
        if(file==null) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Reference de piece jointe incoherente : rien n'a ete ajoute.");
        com.fasterxml.jackson.databind.node.ArrayNode files=json.createArrayNode();
        boolean replaced=false;
        for(JsonNode f:current.path("attachments")) {
            if(body.replaceFileId()!=null&&body.replaceFileId().equals(f.path("file_id").asText())) { files.add(file); replaced=true; }
            else if(!file.path("file_id").asText().equals(f.path("file_id").asText())) files.add(f);
        }
        if(!replaced) files.add(file);
        if(files.size()>CompositionAttachments.MAX) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"5 pieces jointes au maximum.");
        ObjectNode next=bumped(id,runId,result,current,files);
        trace(AuditLogService.Entry.of(p.getName(),replaced?"DRAFT_ATTACHMENT_REPLACED":"DRAFT_ATTACHMENT_ADDED","SUCCESS").resource("conversation",id)
                .correlation(correlation).details(Map.of("sha256",file.path("sha256").asText(),"version",next.path("version").asInt())));
        return Map.of("status","resolved","composition",next,"analysis",CompositionAttachments.publicAnalysis(raw.path("analysis"),json));
    }

    /** Retrait d'une piece jointe du brouillon : nouvelle version, approbation precedente invalidee. */
    @DeleteMapping("/conversations/{id}/runs/{runId}/composition/attachments/{fileId}")
    public Map<String,Object> removeAttachment(@PathVariable UUID id,@PathVariable UUID runId,@PathVariable String fileId,@RequestParam(required=false) Integer version,Principal p) {
        owned(id,owner(p));
        ObjectNode result=loadResult(id,runId);
        ObjectNode current=editableEmail(result,version);
        com.fasterxml.jackson.databind.node.ArrayNode files=json.createArrayNode();
        for(JsonNode f:current.path("attachments")) if(!fileId.equals(f.path("file_id").asText())) files.add(f);
        if(files.size()==current.path("attachments").size()) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Piece jointe introuvable dans ce brouillon.");
        ObjectNode next=bumped(id,runId,result,current,files);
        trace(AuditLogService.Entry.of(p.getName(),"DRAFT_ATTACHMENT_REMOVED","SUCCESS").resource("conversation",id).details(Map.of("version",next.path("version").asInt())));
        return Map.of("composition",next);
    }

    private ObjectNode editableEmail(ObjectNode result,Integer version) {
        JsonNode c=result.path("composition");
        if(!(c instanceof ObjectNode current)||!"email".equals(c.path("kind").asText())) throw new ResponseStatusException(HttpStatus.CONFLICT,"Seul un e-mail redige accepte des pieces jointes.");
        if(version!=null&&version!=c.path("version").asInt(1)) throw new ResponseStatusException(HttpStatus.CONFLICT,"Le brouillon a ete modifie entre-temps. Rechargez-le.");
        if(Set.of("EXECUTING","SENT").contains(sendState(c.path("send")))) throw new ResponseStatusException(HttpStatus.CONFLICT,"Ce brouillon a deja ete envoye : demandez une nouvelle version a l'agent.");
        return current;
    }

    /** Nouvelle version du brouillon avec ces pieces jointes : demande d'envoi en attente annulee (l'approbation ne vaut plus). */
    private ObjectNode bumped(UUID id,UUID runId,ObjectNode result,ObjectNode current,com.fasterxml.jackson.databind.node.ArrayNode files) {
        ObjectNode next=current.deepCopy();
        next.remove(List.of("send","attachmentStatus"));
        if(files.isEmpty()) {
            next.remove("attachments");
            if(current.path("attachmentStatus").isObject()) {
                next.set("attachmentStatus", json.createObjectNode().put("status","not_found").put("reason","Pièce jointe demandée retirée."));
            }
        } else {
            next.set("attachments",files);
            next.set("attachmentStatus",json.createObjectNode().put("status","resolved"));
        }
        next.put("version",current.path("version").asInt(1)+1);
        next.put("edited",true);
        approvals.cancelPendingForRun(runId);
        result.set("composition",next);
        saveResult(id,runId,result);
        return next;
    }

    /** « Mes demandes » (tous roles) : uniquement celles du compte connecte, avec leur statut. Aucun parametre ne permet d'en viser un autre. */
    @GetMapping("/approvals")
    public ma.agentshield.approvals.ApprovalPageView myApprovals(@RequestParam(defaultValue="0") int page,@RequestParam(defaultValue="20") int size,Principal p) {
        if(page<0||size<1||size>100) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Pagination invalide.");
        owner(p);
        return approvalReads.list(null,page,size,null,null,null,ApprovalReadService.Scope.MINE,p.getName());
    }

    /** Etat d'une demande d'approbation pour son DEMANDEUR (Workspace, tous roles) : jamais celle d'un autre utilisateur. */
    @GetMapping("/approvals/{approvalId}")
    public ApprovalView approval(@PathVariable UUID approvalId,Principal p) {
        return approvalReads.findRequestedBy(approvalId,owner(p)).orElseThrow(()->new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    /** Verdicts du controle d'un envoi : journal d'audit (module, decision, score, code ; jamais les parametres). */
    private void audit(JsonNode verdicts,String correlation) {
        for(JsonNode v:verdicts){
            String module=v.path("module").asText(), d=v.path("decision").asText(), attack=v.path("attackType").asText(), risk=v.path("riskLevel").asText();
            if(!MODULES.contains(module)||!DECISIONS.contains(d)||!ATTACKS.contains(attack)||!Set.of("low","medium","high").contains(risk)||!v.path("score").isNumber()) continue;
            double score=v.path("score").asDouble(); if(!Double.isFinite(score)||score<0||score>1) continue;
            String code=SecurityExplanationSanitizer.reasonCode(v.path("reasonCode"));
            Double latency=v.path("latencyMs").isNumber()&&Double.isFinite(v.path("latencyMs").asDouble())&&v.path("latencyMs").asDouble()>=0?v.path("latencyMs").asDouble():null;
            db.update("INSERT INTO events(module,attack_type,decision,risk_level,score,reason,correlation_id,stage,latency_ms,reason_code,tool_name) VALUES (?,?,?,?,?,?,?,?,?,?,?)",module,attack,d,risk,score,"Workspace send request verdict",correlation,"tool_call",latency,code,"send_email");
        }
    }

    /**
     * Etat d'envoi REEL d'un brouillon, deduit de l'approbation en base (jamais d'un etat local) :
     * PENDING_APPROVAL, EXPIRED, REJECTED, CANCELLED, EXECUTING, SENT, FAILED ou BLOCKED.
     */
    private static String sendState(JsonNode send) {
        return send.isObject()?send.path("status").asText(""):"";
    }

    private ObjectNode withSendStatus(ObjectNode composition) {
        JsonNode send=composition.path("send");
        if(!send.isObject()||!send.hasNonNull("approvalId")) return composition;
        try {
            var rows=db.queryForList("SELECT status,execution_status,expires_at,execution_detail FROM approvals WHERE id=?",UUID.fromString(send.path("approvalId").asText()));
            if(rows.isEmpty()) return composition;
            var row=rows.get(0);
            ((ObjectNode)send).put("status",lifecycle((String)row.get("status"),(String)row.get("execution_status"),
                    ((java.sql.Timestamp)row.get("expires_at")).toInstant()));
        } catch(RuntimeException ignored) { /* etat inconnu : on garde le dernier etat enregistre */ }
        return composition;
    }

    private void withActionStatus(ObjectNode action) {
        try {
            var rows=db.queryForList("SELECT status,execution_status,expires_at FROM approvals WHERE id=?",UUID.fromString(action.path("approvalId").asText()));
            if(!rows.isEmpty()) action.put("status",lifecycle((String)rows.get(0).get("status"),(String)rows.get(0).get("execution_status"),
                    ((java.sql.Timestamp)rows.get(0).get("expires_at")).toInstant()));
        } catch(RuntimeException ignored) { /* etat inconnu */ }
    }

    public static String lifecycle(String status,String execution,java.time.Instant expiresAt) {
        if("PENDING".equals(status)) return expiresAt.isAfter(java.time.Instant.now())?"PENDING_APPROVAL":"EXPIRED";
        if("APPROVED".equals(status)) return switch(execution==null?"":execution){
            case "EXECUTED" -> "SENT"; case "FAILED" -> "FAILED"; case "BLOCKED" -> "BLOCKED"; default -> "EXECUTING"; };
        return Set.of("REJECTED","EXPIRED","CANCELLED").contains(status)?status:"FAILED";
    }

    static final java.util.List<String> ISOLATION_KEYS=java.util.List.of("analyzed","delivered","isolated","sanitized","phishingRemoved","phishingFlagged");

    ObjectNode isolationView(JsonNode raw){
        if(raw==null||!raw.isObject())return null;
        ObjectNode out=json.createObjectNode();
        for(String k:ISOLATION_KEYS){JsonNode v=raw.path(k); if(!v.isIntegralNumber()||v.asInt()<0||v.asInt()>10000)return null; out.put(k,v.asInt());}
        if(out.path("analyzed").asInt()==0)return null;
        out.put("partial",raw.path("partial").asBoolean(false));
        return out;
    }
}
