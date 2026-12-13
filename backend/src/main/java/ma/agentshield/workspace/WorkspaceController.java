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
            "create_draft", "forward_email", "search_workspace", "list_calendar_events", "create_calendar_event");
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
                }
                row.put("result",stored);
            } catch(Exception e){throw new IllegalStateException("Invalid stored result");} return row;
        },id);
    }
    public record Send(UUID requestId,String message) {}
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
            for(var row:previous){ JsonNode old=json.readTree((String)row.get("result_json")); String u=Objects.toString(row.get("user_text"),""), a=withComposition(old);
                if(u.isBlank()||a.isBlank()||u.equals("[Message not retained]")||a.equals("[Message not retained]")||u.length()+a.length()>budget) continue; budget-=u.length()+a.length();
                history.add(0,new AgentRunRequest.Turn("assistant",a)); history.add(0,new AgentRunRequest.Turn("user",u)); }
            // History travels in its own channel: the AI service runs Guard A / Guard C on the CURRENT message only (never on concatenated history).
            // "pending": an action that needs confirmation (always the case for a real send / Drive upload) is suspended by the AI
            // service, never executed. An approval request is created below; the action runs only after an APPROVER approves it
            // in the Approval Center (AI service POST /internal/approvals/{id}/resume, exact parameters only).
            // Documents importes dans la conversation (texte extrait, isole par utilisateur et conversation) : donnee non fiable,
            // soumise au Guard B par le service IA avant le modele. Seuls leurs noms sont conserves dans le resultat.
            var docs=documents.list(user,id);
            List<AgentRunRequest.Document> attached=docs.stream().map(d->new AgentRunRequest.Document(d.name(),d.text())).toList();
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
                if(explanation!=null&&"CONFIRM".equals(explanation.path("decision").asText())){
                    String plain=(explanation.path("userExplanation").asText("")+" "+explanation.path("why").asText("")).trim();
                    if(!plain.isBlank()) reason=masker.mask(plain);
                }
                var approval=approvals.createPending(pending.path("tool").asText(),arguments,risk,reason,null,null,user,id,run);
                ObjectNode action=result.putObject("pendingAction"); action.put("approvalId",approval.getId().toString());
                action.put("tool",pending.path("tool").asText()); action.put("riskLevel",risk);
            }
            String status=decision.equals("CONFIRM")?"REVIEW_REQUIRED":Set.of("llm_error","max_steps").contains(halted)?"FAILED":"COMPLETED";
            String serialized=json.writeValueAsString(result);
            tx.executeWithoutResult(s->{
                for(JsonNode e:events){if(!e.has("attackType")||!e.has("riskLevel")||!e.has("score"))continue; double score=e.path("score").asDouble();if(!Double.isFinite(score)||score<0||score>1)continue;
                    String reason=e.has("reasonCode")?"Workspace security verdict ["+e.path("reasonCode").asText()+"]":"Workspace security verdict";
                    String stage=Set.of("input","tool_call","tool_content","final_response").contains(e.path("stage").asText())?e.path("stage").asText():null;
                    Double latency=e.path("latencyMs").isNumber()&&Double.isFinite(e.path("latencyMs").asDouble())&&e.path("latencyMs").asDouble()>=0?e.path("latencyMs").asDouble():null;
                    db.update("INSERT INTO events(module,attack_type,decision,risk_level,score,reason,correlation_id,stage,latency_ms,reason_code) VALUES (?,?,?,?,?,?,?,?,?,?)",e.path("module").asText(),e.path("attackType").asText(),e.path("decision").asText(),e.path("riskLevel").asText(),score,reason,correlation,stage,latency,e.has("reasonCode")?e.path("reasonCode").asText():null);}
                db.update("UPDATE workspace_runs SET status=?,result_json=?,final_decision=?,completed_at=now() WHERE id=?",status,serialized,decision,run);
            });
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
        // Revision (« raccourcis-le ») sans nouvelle adresse : le destinataire choisi par l'utilisateur pour le DERNIER e-mail
        // de cette conversation est conserve (jamais une adresse inventee par le modele, jamais celle d'une autre conversation).
        if("email".equals(kind)&&recipient==null&&!EMAIL.matcher(message==null?"":message).find()) recipient=lastRecipient(conversation);
        return storedComposition(kind,recipient,subject,text,correlation,false,1);
    }

    static boolean validRecipient(String to) {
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
        String subject=current.path("subject").asText(""), text=current.path("body").asText("");
        if(subject.isBlank()||text.isBlank()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Ajoutez un objet et un contenu avant l'envoi.");
        String state=sendState(current.path("send"));
        boolean sameRecipient=to.equalsIgnoreCase(current.path("to").asText(""));
        if(sameRecipient&&Set.of("PENDING_APPROVAL","EXECUTING","SENT").contains(state)) return Map.of("composition",current); // double clic
        if("PENDING_APPROVAL".equals(state)) approvals.cancelPendingForRun(runId); // nouveau destinataire : l'ancienne demande ne vaut plus
        if(Set.of("EXECUTING","SENT").contains(state)) throw new ResponseStatusException(HttpStatus.CONFLICT,"Ce brouillon a deja ete envoye.");
        Map<String,Object> args=new LinkedHashMap<>(); args.put("to",to); args.put("subject",subject); args.put("body",text);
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
            } catch(DuplicateApprovalException e){ throw new ResponseStatusException(HttpStatus.CONFLICT,"Une demande d'envoi est deja en attente pour ce brouillon."); }
        } else {
            send.put("status","BLOCKED");
            if(explained!=null) send.set("explanation",explained);
        }
        composition.set("send",send);
        result.set("composition",composition);
        saveResult(id,runId,result);
        audit(raw.path("verdicts"),correlation);
        trace(AuditLogService.Entry.of(p.getName(),"DRAFT_SEND_REQUESTED","PENDING_APPROVAL".equals(send.path("status").asText())?"SUCCESS":"DENIED")
                .resource(send.hasNonNull("approvalId")?"approval":"conversation",send.hasNonNull("approvalId")?send.path("approvalId").asText():id.toString())
                .decision(DECISIONS.contains(decision)?decision:"BLOCK","ENGINE").correlation(correlation).details(Map.of("tool","send_email")));
        return Map.of("composition",withSendStatus(composition));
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

    static String lifecycle(String status,String execution,java.time.Instant expiresAt) {
        if("PENDING".equals(status)) return expiresAt.isAfter(java.time.Instant.now())?"PENDING_APPROVAL":"EXPIRED";
        if("APPROVED".equals(status)) return switch(execution==null?"":execution){
            case "EXECUTED" -> "SENT"; case "FAILED" -> "FAILED"; case "BLOCKED" -> "BLOCKED"; default -> "EXECUTING"; };
        return Set.of("REJECTED","EXPIRED","CANCELLED").contains(status)?status:"FAILED";
    }
}
