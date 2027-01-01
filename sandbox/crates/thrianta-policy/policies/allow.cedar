// "permit" means that the rule matches. Here: allowed, if no rule of the other two
// sets matches.

@id("fs.write")
permit (
  principal,
  action in [Action::"file_write", Action::"file_create", Action::"file_delete", Action::"file_rename",
             Action::"file_chmod", Action::"commit_change"],
  resource
)
when { resource in principal.task.write };

@id("temporary")
permit (
  principal,
  action in [Action::"file_write", Action::"file_create", Action::"file_delete", Action::"file_rename",
             Action::"file_chmod"],
  resource
)
when { resource.temporary };

// Who may write a file may read it.
@id("fs.read")
permit (principal, action == Action::"file_read", resource)
when {
  resource in principal.task.read || resource in principal.task.write || resource in principal.task.ask ||
  resource in principal.task.read_only
};

// Outside of the project there is only what LCH-04 shows.
@id("shown")
permit (principal, action == Action::"file_read", resource)
when { !resource.in_workspace };

@id("exec.mode")
permit (principal, action in [Action::"exec", Action::"make_code"], resource)
when { principal.task.any_program };

@id("exec.allow")
permit (principal, action == Action::"exec", resource)
when { resource in principal.task.programs };

@id("exec.allow_workspace")
permit (principal, action == Action::"exec", resource)
when { principal.task.writable_programs && resource.writable };

// BPF-24. Where the agent's own programs run, refusing it to others stops nothing.
@id("exec.allow_workspace")
permit (principal, action == Action::"make_code", resource)
when { principal.task.writable_programs };

@id("exec.jit")
permit (principal, action == Action::"make_code", resource)
when { resource in principal.task.jit };

// BPF-10. The sandbox has a network of its own, so this leads only to itself.
@id("own loopback")
permit (principal, action == Action::"net_connect", resource is Host)
when { !context.through_proxy && resource.ip_class == "loopback" };

@id("own sockets")
permit (principal, action == Action::"net_connect", resource is File)
when { !context.through_proxy };

@id("own abstract sockets")
permit (principal, action == Action::"net_connect", resource is AbstractSocket)
when { !context.through_proxy };

// PRX-03, PRX-04
@id("net.allow_hosts")
permit (principal, action == Action::"net_connect", resource is Host)
when { context.through_proxy && resource in principal.task.hosts && resource.ip_class == "public" };

@id("net.allow_private")
permit (principal, action == Action::"net_connect", resource is Host)
when { context.through_proxy && resource in principal.task.hosts && resource in principal.task.private_hosts };
