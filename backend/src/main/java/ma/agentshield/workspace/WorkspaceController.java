package ma.agentshield.workspace;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.security.Principal;
import java.util.*;
import ma.agentshield.approvals.ApprovalService;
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
    private static final Set<String> COMPOSITION_KINDS = Set.of("email", "message", "lettre", "compte_rendu", "document");
    private static final java.util.regex.Pattern EMAIL = java.util.regex.Pattern.compile("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    static final int MAX_COMPOSITION_BODY = 20000;
    static final int MAX_COMPOSITION_SUBJECT = 300;
    private static final Set<String> DECISIONS = Set.of("ALLOW", "SANITIZE", "CONFIRM", "BLOCK");
    private static final Set<String> MODULES = Set.of("A", "B", "C", "D", "ENGINE");
    private static final Set<String> ATTACKS = Set.of("none", "direct_injection", "indirect_injection", "tool_abuse", "data_leak");
    private static final Set<String> TOOLS = Set.of("read_email", "browse_web", "read_file", "send_email", "delete_file",
            "list_emails", "reply_email", "list_drive_files", "read_drive_file", "upload_drive_file",
            "read_attachment", "save_attachment_to_drive", "share_drive_file", "label_email", "archive_email",
            "create_draft", "forward_email", "search_workspace", "list_calendar_events", "create_calendar_event");
    /** A RUNNING row older than the AI timeout plus a margin belongs to a crashed request: it must not lock the conversation. */
    private final long staleRunSeconds;
    public WorkspaceController(JdbcTemplate db, AiServiceClient ai, ObjectMapper json, TransactionTemplate tx,
            ApprovalService approvals, SecretMasker masker, SecurityExplanationSanitizer explanations, WorkspaceDocumentStore documents,
            @Value("${agentshield.ai-service.timeout-ms:10000}") long aiTimeoutMs) {
        this.db=db; this.ai=ai; this.json=json; this.tx=tx; this.approvals=approvals; this.masker=masker; this.explanations=explanations; this.documents=documents;
        this.staleRunSeconds=Math.max(60, aiTimeoutMs/1000 + 300);
    }
    private UUID owner(Principal p) {
        return db.queryForObject("SELECT id FROM users WHERE username=? AND enabled", UUID.class, p.getName());
    }
    private void owned(UUID id, UUID user) {
        if (!Boolean.TRUE.equals(db.queryForObject("SELECT EXISTS(SELECT 1 FROM workspace_conversations WHERE id=? AND owner_id=? AND NOT archived)", Boolean.class,id,user)))
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
    @GetMapping("/conversations")
    public List<Map<String,Object>> list(Principal p) {
        return db.queryForList("SELECT id,title,created_at AS \"createdAt\" FROM workspace_conversations WHERE owner_id=? AND NOT archived ORDER BY created_at DESC LIMIT 100",owner(p));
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
        db.update("UPDATE workspace_conversations SET title=left(?,100) WHERE id=? AND owner_id=?",title,id,user);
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
            try { row.put("result",rs.getString("result_json")==null?null:json.readTree(rs.getString("result_json"))); } catch(Exception e){throw new IllegalStateException("Invalid stored result");} return row;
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
            if(autoTitle!=null) db.update("UPDATE workspace_conversations SET title=left(?,100) WHERE id=? AND title=?",autoTitle,id,ConversationTitles.DEFAULT);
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
            ObjectNode composition=Set.of("ALLOW","SANITIZE").contains(decision)&&halted.isEmpty()?composition(raw.path("composition"),correlation):null;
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
                var approval=approvals.createPending(pending.path("tool").asText(),arguments,risk,reason,null,null);
                ObjectNode action=result.putObject("pendingAction"); action.put("approvalId",approval.getId().toString());
                action.put("tool",pending.path("tool").asText()); action.put("riskLevel",risk);
            }
            String status=decision.equals("CONFIRM")?"REVIEW_REQUIRED":Set.of("llm_error","max_steps").contains(halted)?"FAILED":"COMPLETED";
            String serialized=json.writeValueAsString(result);
            tx.executeWithoutResult(s->{
                for(JsonNode e:events){if(!e.has("attackType")||!e.has("riskLevel")||!e.has("score"))continue; double score=e.path("score").asDouble();if(!Double.isFinite(score)||score<0||score>1)continue;
                    String reason=e.has("reasonCode")?"Workspace security verdict ["+e.path("reasonCode").asText()+"]":"Workspace security verdict";
                    db.update("INSERT INTO events(module,attack_type,decision,risk_level,score,reason,correlation_id) VALUES (?,?,?,?,?,?,?)",e.path("module").asText(),e.path("attackType").asText(),e.path("decision").asText(),e.path("riskLevel").asText(),score,reason,correlation);}
                db.update("UPDATE workspace_runs SET status=?,result_json=?,final_decision=?,completed_at=now() WHERE id=?",status,serialized,decision,run);
            });
            return Map.of("id",run,"status",status,"message",safeInput,"result",result);
        } catch(Exception e){db.update("UPDATE workspace_runs SET status='FAILED',completed_at=now() WHERE id=? AND status='RUNNING'",run);throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Execution unavailable. Check history before retrying.");}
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
    private ObjectNode composition(JsonNode raw,String correlation) {
        if(!raw.isObject()) return null;
        String kind=raw.path("kind").asText(""), to=raw.path("to").asText(""), subject=raw.path("subject").asText(""), text=raw.path("body").asText("");
        if(!COMPOSITION_KINDS.contains(kind)||text.isBlank()) return null;
        return storedComposition(kind,"email".equals(kind)&&EMAIL.matcher(to).matches()&&to.length()<=254?to:null,subject,text,correlation,false);
    }

    private ObjectNode storedComposition(String kind,String to,String subject,String text,String correlation,boolean edited) {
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
        return c;
    }

    public record CompositionEdit(String subject,String body) {}

    /**
     * Modification d'un bloc de redaction par l'utilisateur : enregistree dans la conversation, JAMAIS envoyee. Un envoi ulterieur
     * repasse par l'agent (Guard A, C, D, moteur) et par une approbation liee a l'empreinte exacte du contenu final.
     */
    @PutMapping("/conversations/{id}/runs/{runId}/composition")
    public Map<String,Object> editComposition(@PathVariable UUID id,@PathVariable UUID runId,@RequestBody CompositionEdit body,Principal p) {
        owned(id,owner(p));
        if(body==null||body.body()==null||body.body().isBlank()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Le contenu ne peut pas etre vide.");
        String subject=body.subject()==null?"":body.subject().strip();
        if(body.body().length()>MAX_COMPOSITION_BODY||subject.length()>MAX_COMPOSITION_SUBJECT||subject.contains("\n")||subject.contains("\r"))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Contenu trop long ou objet invalide.");
        var rows=db.queryForList("SELECT result_json FROM workspace_runs WHERE id=? AND conversation_id=? AND status='COMPLETED'",runId,id);
        if(rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        try {
            ObjectNode result=(ObjectNode)json.readTree((String)rows.get(0).get("result_json"));
            JsonNode current=result.path("composition");
            if(!current.isObject()) throw new ResponseStatusException(HttpStatus.CONFLICT,"Aucun contenu redige a modifier.");
            ObjectNode next=storedComposition(current.path("kind").asText("document"),current.hasNonNull("to")?current.path("to").asText():null,
                    subject,body.body().strip(),runId.toString(),true);
            if(next==null) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Modification non enregistree : controle de confidentialite indisponible.");
            result.set("composition",next);
            db.update("UPDATE workspace_runs SET result_json=? WHERE id=? AND conversation_id=?",json.writeValueAsString(result),runId,id);
            return Map.of("composition",next);
        } catch(ResponseStatusException e){throw e;} catch(Exception e){throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Modification non enregistree.");}
    }
}
