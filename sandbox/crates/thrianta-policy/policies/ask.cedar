// "permit" means that the rule matches. Here: a person decides.

@id("fs.ask")
permit (
  principal,
  action in [Action::"file_write", Action::"file_create", Action::"file_delete", Action::"file_rename",
             Action::"file_chmod", Action::"commit_change"],
  resource
)
when { resource in principal.task.ask };

// POL-08: added while the sandbox runs. Only for what the grant allows, so a refusal
// stays one.
@id("fs.ask (added)")
permit (
  principal,
  action in [Action::"file_write", Action::"file_create", Action::"file_delete", Action::"file_rename",
             Action::"file_chmod", Action::"commit_change"],
  resource
)
when { resource in principal.task.added_ask && resource in principal.task.write };

// BPF-07: moving a directory with something in it that is asked about.
@id("above fs.ask")
permit (principal, action == Action::"file_rename", resource)
when { resource.above_ask && resource in principal.task.write };

// CMT-06: also where the grant allows writing. What it does not allow is refused.
@id("sensitive")
permit (principal, action == Action::"commit_change", resource)
when { resource.sensitive && resource in principal.task.write };

// PRX-03, NET-09: a name that no entry covers, for HTTP or HTTPS. After a yes, its address is
// still checked.
@id("net.unlisted")
permit (principal, action == Action::"net_connect", resource is Host)
when {
  context.through_proxy && principal.task.ask_unlisted && resource.ip_class == "unknown" &&
  !(resource in principal.task.hosts) && (resource.port == 80 || resource.port == 443)
};
