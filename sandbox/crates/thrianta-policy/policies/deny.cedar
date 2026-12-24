// "permit" means that the rule matches. Here: refused, whatever else matches.

@id("fs.deny")
permit (principal, action, resource)
when { resource in principal.task.deny };

// BPF-08
@id("setuid")
permit (principal, action in [Action::"file_create", Action::"file_chmod"], resource)
when { context.setid };

// BPF-07
@id("leads to a rule")
permit (
  principal,
  action in [Action::"file_write", Action::"file_create", Action::"file_delete", Action::"file_rename"],
  resource
)
when { resource.leads && !(action == Action::"file_create" && context.directory) };
