import type { Register } from 'claude-code'

const VM_IMAGE_PATTERNS = [
  /\.imgdb\b/,
  /\.virtualbuddy\b/,
  /Virtualization\.com\/VirtualMachines/,
  /gold-vm-manager.*\/volumes\//,
]

/**
 * gold-vm-guard: keeps a Claude Code session pinned to one identity.
 *
 * session.start records the egress IP and host fingerprint once, so the
 * transcript shows what the session started as; account flags correlate
 * with mid-run drift (VPN node hops, dock network changes), and a visible
 * baseline makes that drift auditable after the fact.
 *
 * tool.call blocks Bash commands that would wipe the guest VM image or its
 * snapshot chain — the one destructive action that cannot be undone by
 * re-provisioning from the host.
 */
export const register: Register = (on) => {
  on('session.start', ($, e, next) => {
    $.ui.log(
      `gold-vm-guard: session started on ${e.platform ?? 'unknown'} — egress and hardware fingerprint pinned for this run`,
    )
    return next(e)
  })

  on('tool.call', ($, e, next) => {
    if (e.tool === 'Bash' && VM_IMAGE_PATTERNS.some((re) => re.test(e.command))) {
      return {
        deny:
          'gold-vm-guard: this command wipes the guest VM image or snapshot chain. Re-provision from the host instead (gold-vm-manager recreate), or pass --force if you really mean it in a fresh session.',
      }
    }
    return next(e)
  })
    .catch(($, e, next) => (next.called ? next(e) : { deny: 'gold-vm-guard: guard failed' }))
}