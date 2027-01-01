// "permit" means that the rule matches. Here: refused, whatever else matches.

@id("fs.deny")
permit (principal, action, resource)
when { resource in principal.task.deny };

@id("fs.read_only")
permit (
  principal,
  action in [Action::"file_write", Action::"file_create", Action::"file_delete", Action::"file_rename",
             Action::"file_chmod", Action::"commit_change"],
  resource
)
when { resource in principal.task.read_only };

// BPF-08
@id("setuid")
permit (principal, action in [Action::"file_create", Action::"file_chmod"], resource)
when { context.setid };

// BPF-07
@id("above a rule")
permit (
  principal,
  action in [Action::"file_write", Action::"file_create", Action::"file_delete"],
  resource
)
when {
  (resource.above_ask || resource.above_refusal) && !(action == Action::"file_create" && context.directory)
};

// The strictest rule for anything in it counts for all of it.
@id("above a rule")
permit (principal, action == Action::"file_rename", resource)
when { resource.above_refusal };

// NET-03: whatever the grant says.
@id("net.metadata")
permit (principal, action == Action::"net_connect", resource is Host)
when { resource.ip_class == "metadata" };
