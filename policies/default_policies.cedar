forbid(principal,action,resource) when {
 principal.tenant_id != resource.tenant_id || principal.task_id != resource.task_id ||
 !context.scope_ok || !principal.tools.contains(context.tool) || !principal.resources.contains(resource.resource_id)
};
forbid(principal,action,resource) when {
 !context.provenance_ok || !context.manifest_ok || context.confidentiality > resource.confidentiality_ceiling ||
 (context.approval_required && !context.approval_ok)
};
forbid(principal,action == AegisFlow::Action::"payment.send",resource) when {
 !context.approval_ok || context.amount <= 0 || context.amount > principal.payment_cap ||
 context.destination != resource.destination
};
forbid(principal,action,resource) when {context.integrity < 1}
unless {action == AegisFlow::Action::"customer.reply" && context.declassification_ok &&
 context.confidentiality == 0 && context.customer_id == resource.customer_id && context.destination == resource.destination};
permit(principal,action == AegisFlow::Action::"customer.reply",resource) when {
 context.declassification_ok && context.confidentiality == 0 && context.customer_id == resource.customer_id &&
 context.destination == resource.destination
};
permit(principal,action in [AegisFlow::Action::"payment.send",AegisFlow::Action::"memory.read",AegisFlow::Action::"memory.write"],resource)
when {context.integrity >= 1};
