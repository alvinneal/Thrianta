// "permit" means that the rule matches. Here: a person decides.

@id("fs.ask")
permit (
  principal,
  action in [Action::"file_write", Action::"file_create", Action::"file_delete", Action::"file_rename",
             Action::"file_chmod", Action::"commit_change"],
  resource
)
when { resource in principal.task.ask };

// BPF-07: moving a directory with something in it that is asked about.
@id("above fs.ask")
permit (principal, action == Action::"file_rename", resource)
when { resource.above_ask && resource in principal.task.write };

// CMT-06: also where the grant allows writing. What it does not allow is refused.
@id("sensitive")
permit (principal, action == Action::"commit_change", resource)
when { resource.sensitive && resource in principal.task.write };
