#!/usr/bin/env python3
"""Cross-platform single-window launcher; actual security gates live in deployers."""
from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from core import (DEFAULTS, FIELD_GROUPS, deployment_command, verify_source_manifest, read_profile,
                  validate_profile, write_profile)

BASE = Path(sys.executable).resolve().parent if getattr(sys, 'frozen', False) else Path(__file__).resolve().parent
SITE = BASE / 'site' / 'deployment.json'


def sibling_source() -> Path:
    for root in (BASE.parent / 'aruba-manager-v0.1.4-appliance-source', BASE,
                 BASE.parent / 'source'):
        if (root / 'deployer/windows/Deploy-ArubaManager.ps1').is_file():
            return root
    return BASE.parent / 'aruba-manager-v0.1.4-appliance-source'


class ArubaInstaller(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('Aruba Standalone Manager  |  Secure Deployment  |  v0.1.4')
        self.minsize(920, 660)
        self.geometry('1070x790')
        self.configure(background='#0e1726')
        self.events = queue.Queue()
        self.worker = None
        self.last_success = False
        self.style = ttk.Style()
        self.style.theme_use('clam')
        self.style.configure('TNotebook.Tab', padding=(16, 10), font=('Segoe UI', 10))
        self.style.configure('TLabel', font=('Segoe UI', 10))
        self.style.configure('TButton', font=('Segoe UI', 10))
        self.style.configure('Header.TLabel', font=('Segoe UI', 16, 'bold'))
        try:
            saved = read_profile(SITE)
        except Exception as exc:
            saved = dict(DEFAULTS)
            messagebox.showwarning('Site profile rejected', str(exc))
        self.vars = {key: tk.StringVar(value=str(saved.get(key, DEFAULTS.get(key, ''))))
                     for group in FIELD_GROUPS.values() for key, _ in group}
        self.source = tk.StringVar(value=str(sibling_source()))
        self.release = tk.StringVar(value=str(BASE.parent / 'release'))
        self.cert_pin = tk.StringVar()
        self.token_secret = tk.StringVar()
        self.pin_confirmed = tk.BooleanVar(value=False)
        self.token_confirmed = tk.BooleanVar(value=False)
        self._create_ui()
        self.after(100, self._process_events)
        self.protocol('WM_DELETE_WINDOW', self._on_close)

    def _create_ui(self):
        outer = ttk.Frame(self, padding=(20, 14))
        outer.pack(fill='both', expand=True)
        ttk.Label(outer, text='Aruba Standalone Manager', style='Header.TLabel').pack(anchor='w')
        ttk.Label(outer, text='Signed v0.1.4 QCOW2  ·  Proxmox VE 9.x  ·  Windows / Linux REST deployment').pack(anchor='w', pady=(1, 8))
        ttk.Label(outer, text='Deployment workstation only — the manager runs inside the Proxmox VM. No root Proxmox password is used.').pack(anchor='w', pady=(0, 10))
        nb = ttk.Notebook(outer)
        nb.pack(fill='both', expand=True)
        self.nb = nb
        setup = ttk.Frame(nb, padding=18)
        nb.add(setup, text='1. Release & Trust')
        self._path_row(setup, 'Source repository', self.source)
        self._path_row(setup, 'Signed release folder', self.release)
        ttk.Label(setup, text='Independently verified release signing certificate SHA-256 (required)').pack(anchor='w', pady=(22, 2))
        ttk.Entry(setup, textvariable=self.cert_pin, width=85).pack(fill='x')
        ttk.Label(setup, text='Do NOT copy the fingerprint from the release ZIP itself. Obtain it from a trusted separate channel.', wraplength=760).pack(anchor='w', pady=(4, 14))
        ttk.Checkbutton(setup, text='I verified the release certificate fingerprint through a separate trusted channel', variable=self.pin_confirmed).pack(anchor='w', pady=5)
        ttk.Label(setup, text='The signed release (including QCOW2, manifest, certificate, scan reports and policy) must already exist. This utility does not build it.', wraplength=800).pack(anchor='w', pady=(12, 6))
        for group, fields in FIELD_GROUPS.items():
            page = ttk.Frame(nb, padding=16)
            nb.add(page, text=('2. Proxmox' if group == 'Proxmox' else '3. Network' if group == 'Appliance & Network' else '4. Admin & VM'))
            canvas = tk.Canvas(page, bg='#f7f9fc', highlightthickness=0)
            yscroll = ttk.Scrollbar(page, orient='vertical', command=canvas.yview)
            form = ttk.Frame(canvas, padding=(12, 12))
            form.bind('<Configure>', lambda e, c=canvas: c.configure(scrollregion=c.bbox('all')))
            cwin = canvas.create_window((0,0), window=form, anchor='nw')
            canvas.bind('<Configure>', lambda e, c=canvas, w=cwin: c.itemconfigure(w, width=e.width))
            canvas.configure(yscrollcommand=yscroll.set)
            canvas.pack(side='left', fill='both', expand=True)
            yscroll.pack(side='right', fill='y')
            for i,(key,label) in enumerate(fields):
                ttk.Label(form, text=label).grid(row=i, column=0, sticky='w', pady=7, padx=(0, 12))
                entry = ttk.Entry(form, textvariable=self.vars[key], width=78)
                entry.grid(row=i, column=1, sticky='ew', pady=7)
                if key == 'ssh_public_key':
                    ttk.Button(form, text='Browse…', command=lambda: self._browse_key()).grid(row=i,column=2, padx=(8,0))
            form.grid_columnconfigure(1, weight=1)
        finish = ttk.Frame(nb, padding=18)
        nb.add(finish, text='5. Deploy')
        ttk.Label(finish, text='Temporary Proxmox token secret (never written to site profile)').pack(anchor='w', pady=(1,4))
        ttk.Entry(finish, textvariable=self.token_secret, show='●', width=80).pack(fill='x')
        ttk.Checkbutton(finish, text='The installer token is privilege-separated, expires soon, and has reviewed limited scope', variable=self.token_confirmed).pack(anchor='w', pady=12)
        ttk.Label(finish, text='All release signature, appliance checksum, TLS and Proxmox host checks are performed by the original deployment engine. No unsafe flags are available.', wraplength=800).pack(anchor='w', pady=(0,8))
        ttk.Label(finish, text='Deployment output (may display the one-time initial administrator password; never save this log to a shared location):').pack(anchor='w')
        self.log = scrolledtext.ScrolledText(finish, height=16, wrap='word', font=('Consolas', 10), state='disabled')
        self.log.pack(fill='both', expand=True, pady=(5,8))
        self.status = tk.StringVar(value='Ready — configure paths, network details, and credentials before deployment.')
        ttk.Label(outer, textvariable=self.status).pack(anchor='w', pady=(8,5))
        actions = ttk.Frame(outer)
        actions.pack(fill='x')
        ttk.Button(actions, text='Check local inputs', command=self.check).pack(side='left', padx=(0,10))
        ttk.Button(actions, text='Save non-secret site profile', command=self.save_only).pack(side='left')
        self.deploy_button = ttk.Button(actions, text='Deploy signed appliance', command=self.deploy)
        self.deploy_button.pack(side='right')

    def _path_row(self, parent, label, variable):
        ttk.Label(parent, text=label).pack(anchor='w', pady=(8, 2))
        row = ttk.Frame(parent)
        row.pack(fill='x')
        ttk.Entry(row, textvariable=variable).pack(side='left', fill='x', expand=True)
        ttk.Button(row, text='Browse…', command=lambda: self._browse_dir(variable)).pack(side='left', padx=(8,0))

    def _browse_dir(self, variable):
        value = filedialog.askdirectory(initialdir=variable.get() or str(BASE))
        if value:
            variable.set(value)

    def _browse_key(self):
        value = filedialog.askopenfilename(title='Select a public SSH key (.pub)')
        if value:
            self.vars['ssh_public_key'].set(value)

    def _get_profile(self):
        raw = {k: var.get() for k,var in self.vars.items()}
        return validate_profile(raw, pin=self.cert_pin.get(), source=Path(self.source.get()),
                                release=Path(self.release.get()))

    def check(self):
        try:
            self._get_profile()
            if not self.pin_confirmed.get():
                raise ValueError('Confirm that the release certificate pin was obtained independently')
            self.status.set('Local input checks passed. Cryptographic / live checks run inside the deployment engine.')
            messagebox.showinfo('Local inputs OK', 'Site settings passed local validation.\n\nThis does NOT mean the release signature, Proxmox TLS, host policy, or live connectivity have been verified yet.')
        except Exception as exc:
            self.status.set('Local validation failed — correct the highlighted settings')
            messagebox.showerror('Check failed', str(exc))

    def save_only(self):
        try:
            profile = self._get_profile()
            if not self.pin_confirmed.get():
                raise ValueError('Confirm independent signing fingerprint verification before saving')
            write_profile(profile, SITE)
            self.status.set('Saved non-secret site profile (release pin and token secret were not saved).')
            messagebox.showinfo('Saved', f'Non-secret site profile saved to:\n{SITE}\n\nRelease certificate pin and API secret were NOT saved.')
        except Exception as exc:
            messagebox.showerror('Save rejected', str(exc))

    def deploy(self):
        if self.worker is not None and self.worker.is_alive():
            return
        try:
            profile = self._get_profile()
            if not self.pin_confirmed.get() or not self.token_confirmed.get():
                raise ValueError('Both security attestations must be checked')
            secret = self.token_secret.get()
            if not secret:
                raise ValueError('Temporary token secret is required')
            command = deployment_command(sys.platform, Path(self.source.get()), Path(self.release.get()), SITE, self.cert_pin.get().strip())
            confirm = (f"Target: {profile['proxmox_host']} / {profile['node']}\n"
                       f"Pool: {profile['pool']}  |  VM: {profile['vm_name']}\n"
                       f"Network: {profile['vm_ip_cidr']}  |  AP CIDRs: {', '.join(profile['ap_allowed_cidrs'])}\n\n"
                       'Deploy this reviewed signed appliance?')
            if not messagebox.askyesno('Approve deployment', confirm, default='no'):
                return
            write_profile(profile, SITE)
            self.nb.select(self.nb.tabs()[-1])
            self.last_success = False
            self.deploy_button.configure(state='disabled')
            self.log.configure(state='normal'); self.log.delete('1.0', 'end'); self.log.configure(state='disabled')
            self._append('Starting signed appliance deployment. The original deployer enforces the release and host policy.\n')
            self.token_secret.set('')  # UI field is cleared before subprocess starts
            self.status.set('Deployment running; do not close this window while the temporary token is in use.')
            self.worker = threading.Thread(target=self._run_deployer, args=(command, secret, self.cert_pin.get().strip(), Path(self.source.get())), daemon=True)
            self.worker.start()
        except Exception as exc:
            messagebox.showerror('Deployment refused', str(exc))

    def _run_deployer(self, command, token_secret, release_pin, source):
        child_env = dict(os.environ)
        # Check original source before passing the token; signature/TLS checks live in deployer.
        try:
            self.events.put(('log', 'Checking original source manifest before deployment...\n'))
            count = verify_source_manifest(source)
            self.events.put(('log', f'Original source manifest verified ({count} files).\n'))
        except Exception as exc:
            self.events.put(('error', 'Source integrity precheck failed: ' + str(exc)))
            return
        child_env['PVE_TOKEN_SECRET'] = token_secret
        child_env['ARUBA_RELEASE_CERT_SHA256'] = release_pin
        try:
            proc = subprocess.Popen(command, env=child_env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding='utf-8', errors='replace', bufsize=1)
            child_env.pop('PVE_TOKEN_SECRET', None)
            for line in proc.stdout:
                self.events.put(('log', line.replace(token_secret, '[REDACTED]')))
            rc = proc.wait()
            self.events.put(('done', rc))
        except Exception as exc:
            self.events.put(('error', str(exc).replace(token_secret, '[REDACTED]')))
        finally:
            child_env.pop('PVE_TOKEN_SECRET', None)
            token_secret = None

    def _append(self, text):
        self.log.configure(state='normal')
        self.log.insert('end', text)
        self.log.see('end')
        self.log.configure(state='disabled')

    def _process_events(self):
        try:
            for _ in range(50):
                kind, value = self.events.get_nowait()
                if kind == 'log':
                    self._append(value)
                elif kind == 'done':
                    self.deploy_button.configure(state='normal')
                    if value == 0:
                        self.last_success = True
                        self.status.set('Deployment command succeeded — REVOKE THE TEMPORARY TOKEN on Proxmox now.')
                        self._append('\nSECURITY FOLLOW-UP: revoke the token on Proxmox; verify ISO cleanup, first-login password change, TLS, backups and AP acceptance.\n')
                        messagebox.showinfo('Deployment command completed', 'The deployer reported success. Immediately revoke the temporary token on Proxmox.\n\nThen complete the documented security and physical AP acceptance checklist.')
                    else:
                        self.status.set(f'Deployment failed (exit {value}). Review the output. Revoke token after troubleshooting.')
                        messagebox.showerror('Deployment failed', f'Deployment returned exit code {value}. The VM may be partially created. Review logs before cleanup.')
                elif kind == 'error':
                    self.deploy_button.configure(state='normal')
                    self.status.set('Unable to start deployment')
                    self._append(f'ERROR: {value}\n')
                    messagebox.showerror('Deployment error', value)
        except queue.Empty:
            pass
        self.after(100, self._process_events)

    def _on_close(self):
        if self.worker is not None and self.worker.is_alive():
            messagebox.showwarning('Deployment active', 'Do not close while deployment is active. If interrupted, revoke the token and inspect Proxmox resources.')
            return
        self.token_secret.set('')
        self.cert_pin.set('')
        self.destroy()


if __name__ == '__main__':
    ArubaInstaller().mainloop()
