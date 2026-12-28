// Komodo Action "Deploy New Commits", on both Komodos (zfix and home), scheduled at :15 and :45.
// Redeploys every running repo-based Stack whose deployed commit differs from the latest commit of its branch,
// so any push to the repo reaches all of its Stacks. Image updates come from "Global Auto Update" at :00 and :30.
// Stopped Stacks are left alone. Paste changes into the Action in both Komodo UIs (or via UpdateAction).

const failed: string[] = [];
for (const item of await komodo.read("ListStacks", {})) {
  const state = item.info.state;
  if (state !== "running" && state !== "unhealthy") continue;
  await komodo.write("RefreshStackCache", { stack: item.id });
  const stack = await komodo.read("GetStack", { stack: item.id });
  if (!stack.config.repo && !stack.config.linked_repo) continue;
  const { deployed_hash, latest_hash } = stack.info;
  if (!deployed_hash || !latest_hash || deployed_hash === latest_hash) continue;
  console.log(`${item.name}: ${deployed_hash} -> ${latest_hash}, deploying`);
  const update = await komodo.execute_and_poll("DeployStack", { stack: item.id });
  if (!update.success) failed.push(item.name);
}
if (failed.length) throw new Error(`Deploy failed: ${failed.join(", ")}`);
console.log("Done");
