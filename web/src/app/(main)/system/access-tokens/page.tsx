"use client";

import * as React from "react";

import { CopyIcon, KeyRoundIcon, PlusIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import type { AccessToken } from "@/lib/types";
import { copyText } from "@/lib/utils";

const MAX_NAME = 64;

type TokenState = "active" | "expired" | "revoked";

function stateOf(tok: AccessToken, now: number): TokenState {
  if (tok.revoked_at) return "revoked";
  if (tok.expires_at && new Date(tok.expires_at).getTime() <= now) return "expired";
  return "active";
}

function StateBadge({ state }: { state: TokenState }) {
  switch (state) {
    case "active":
      return <Badge>{t("Active")}</Badge>;
    case "expired":
      return <Badge variant="secondary">{t("Expired")}</Badge>;
    default:
      return <Badge variant="outline">{t("Revoked")}</Badge>;
  }
}

function when(iso: string | null, empty: string): string {
  return iso ? new Date(iso).toLocaleString(intlLocale) : empty;
}

async function copy(text: string) {
  if (await copyText(text)) toast.success(t("Copied"));
  else toast.error(t("Copy failed; select the text and copy it yourself"));
}

// The token is shown once, right after it is created.
function NewToken({ token, onDone }: { token: string; onDone: () => void }) {
  const command = `claude mcp add artex -e ARTEX_URL=${window.location.origin} -e ARTEX_TOKEN=${token} -- artex-mcp`;
  return (
    <Card className="gap-3 border-primary">
      <CardHeader>
        <CardTitle className="text-base">{t("Copy your new token")}</CardTitle>
      </CardHeader>
      <CardContent className="grid gap-4">
        <p className="text-amber-600 text-sm dark:text-amber-400">
          {t("This is the only time the token is shown. Store it now; ARTEX keeps only a hash of it.")}
        </p>
        <div className="grid gap-2">
          <Label htmlFor="at-token">{t("Token")}</Label>
          <div className="flex gap-2">
            <Input id="at-token" readOnly className="font-mono" value={token} onFocus={(e) => e.target.select()} />
            <Button variant="outline" onClick={() => copy(token)}>
              <CopyIcon />
              {t("Copy")}
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="at-cmd">{t("Add to Claude Code")}</Label>
          <div className="flex gap-2">
            <Input id="at-cmd" readOnly className="font-mono" value={command} onFocus={(e) => e.target.select()} />
            <Button variant="outline" onClick={() => copy(command)}>
              <CopyIcon />
              {t("Copy")}
            </Button>
          </div>
          <p className="text-muted-foreground text-xs">
            {t(
              "Install the server first with go install ./cmd/artex-mcp from the ARTEX source. The command stores the token in your Claude Code configuration.",
            )}
          </p>
        </div>
        <div>
          <Button onClick={onDone}>{t("Done")}</Button>
        </div>
      </CardContent>
    </Card>
  );
}

export default function AccessTokensPage() {
  const [tokens, setTokens] = React.useState<AccessToken[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [name, setName] = React.useState("");
  const [expires, setExpires] = React.useState("90");
  const [creating, setCreating] = React.useState(false);
  const [created, setCreated] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    setTokens(await api.accessTokens());
    setLoaded(true);
  }, []);

  React.useEffect(() => {
    load().catch((e) => toast.error(t("Failed to load access tokens: {error}", { error: (e as Error).message })));
  }, [load]);

  async function create() {
    setCreating(true);
    try {
      const r = await api.createAccessToken(name.trim(), Number(expires));
      setCreated(r.token);
      setName("");
      await load();
    } catch (e) {
      toast.error(t("Could not create the token: {error}", { error: (e as Error).message }));
    } finally {
      setCreating(false);
    }
  }

  async function revoke(tok: AccessToken) {
    try {
      await api.revokeAccessToken(tok.id);
      toast.success(t("Token {name} revoked", { name: tok.name }));
      await load();
    } catch (e) {
      toast.error(t("Could not revoke the token: {error}", { error: (e as Error).message }));
    }
  }

  const now = Date.now();
  const nameOK = name.trim().length > 0 && name.trim().length <= MAX_NAME;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("Access tokens")}</h1>
        <p className="text-muted-foreground text-sm">
          {t(
            "Read-only tokens for API clients such as the ARTEX MCP server. A token can read tasks, findings, reports and runs. It cannot change anything, and it cannot read credentials, traffic, workspace files or settings.",
          )}
        </p>
      </div>

      {created && <NewToken token={created} onDone={() => setCreated(null)} />}

      <Card className="gap-3">
        <CardHeader>
          <CardTitle className="text-base">{t("Create a token")}</CardTitle>
        </CardHeader>
        <CardContent>
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              if (nameOK && !creating) void create();
            }}
          >
            <div className="grid min-w-48 flex-1 gap-2">
              <Label htmlFor="at-name">{t("Name")}</Label>
              <Input
                id="at-name"
                maxLength={MAX_NAME}
                placeholder={t("e.g. laptop Claude Code")}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="at-expires">{t("Expires")}</Label>
              <NativeSelect id="at-expires" value={expires} onChange={(e) => setExpires(e.target.value)}>
                <NativeSelectOption value="30">{t("In 30 days")}</NativeSelectOption>
                <NativeSelectOption value="90">{t("In 90 days")}</NativeSelectOption>
                <NativeSelectOption value="0">{t("Never")}</NativeSelectOption>
              </NativeSelect>
            </div>
            <Button type="submit" disabled={!loaded || !nameOK || creating}>
              <PlusIcon />
              {creating ? t("Creating…") : t("Create token")}
            </Button>
          </form>
        </CardContent>
      </Card>

      <Card className="gap-3">
        <CardHeader>
          <CardTitle className="text-base">{t("Tokens")}</CardTitle>
        </CardHeader>
        <CardContent>
          {loaded && tokens.length === 0 ? (
            <div className="flex flex-col items-center gap-2 py-8 text-center text-muted-foreground text-sm">
              <KeyRoundIcon className="size-6" />
              {t("No access tokens yet.")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("Name")}</TableHead>
                    <TableHead>{t("Token")}</TableHead>
                    <TableHead>{t("Status")}</TableHead>
                    <TableHead>{t("Created")}</TableHead>
                    <TableHead>{t("Last used")}</TableHead>
                    <TableHead>{t("Expires")}</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {tokens.map((tok) => {
                    const state = stateOf(tok, now);
                    return (
                      <TableRow key={tok.id}>
                        <TableCell className="font-medium">{tok.name}</TableCell>
                        <TableCell className="font-mono text-xs">{tok.prefix}…</TableCell>
                        <TableCell>
                          <StateBadge state={state} />
                        </TableCell>
                        <TableCell>{when(tok.created_at, "")}</TableCell>
                        <TableCell>{when(tok.last_used_at, t("Never"))}</TableCell>
                        <TableCell>{when(tok.expires_at, t("Never"))}</TableCell>
                        <TableCell className="text-right">
                          {state === "active" && (
                            <AlertDialog>
                              <AlertDialogTrigger asChild>
                                <Button variant="outline" size="sm">
                                  {t("Revoke")}
                                </Button>
                              </AlertDialogTrigger>
                              <AlertDialogContent>
                                <AlertDialogHeader>
                                  <AlertDialogTitle>{t("Revoke {name}?", { name: tok.name })}</AlertDialogTitle>
                                  <AlertDialogDescription>
                                    {t(
                                      "Clients using this token lose access at once. This cannot be undone; create a new token to restore access.",
                                    )}
                                  </AlertDialogDescription>
                                </AlertDialogHeader>
                                <AlertDialogFooter>
                                  <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                                  <AlertDialogAction onClick={() => revoke(tok)}>{t("Revoke")}</AlertDialogAction>
                                </AlertDialogFooter>
                              </AlertDialogContent>
                            </AlertDialog>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
