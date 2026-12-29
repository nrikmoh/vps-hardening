"""Real Linux-PAM dispatch on an alternate temporary service (never /etc/pam.d).
Synthetic auth fixture returns fixed statuses; real authenticator setcred is
also tested when the Ubuntu package is installed. No passwords or real secrets.
"""
import os
import pathlib
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from test_hardening import h

FIXTURE = """
#include <stdlib.h>
int pam_sm_authenticate(void *p,int flags,int argc,const char **argv) {
    return argc ? atoi(argv[0]) : 7;
}
int pam_sm_setcred(void *p,int flags,int argc,const char **argv) { return 0; }
"""
AUDIT_FIXTURE = """
#include <errno.h>
/* Test only: emulate kernels without audit support in restricted containers.
   Never loaded by the production credential probe. */
int audit_open(void) { errno=EPROTONOSUPPORT; return -1; }
"""
AUTH_SOURCE = h.PAM_CREDENTIAL_PROBE_SOURCE.replace(
    'rc=lib.pam_setcred(handle,PAM_ESTABLISH_CRED)',
    'lib.pam_authenticate.argtypes=[c.c_void_p,c.c_int]\n'
    'lib.pam_authenticate.restype=c.c_int\n'
    'rc=lib.pam_authenticate(handle,0)'
)

@unittest.skipUnless(sys.platform.startswith("linux"),"requires Linux-PAM")
class NativePamDispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("cc"):
            raise unittest.SkipTest("C compiler unavailable")
        cls.directory=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.path=pathlib.Path(cls.directory.name)
        cls.service=cls.path/"vps-hardening-credential-probe"
        cls.user=pwd.getpwuid(os.getuid()).pw_name
        cls.other="nobody" if cls.user!="nobody" else "root"
        cls.env=os.environ.copy()
        cls.env.pop("LD_PRELOAD",None)
        cls.fixture=cls.compile("auth_fixture",FIXTURE)
        # Confirm unmodified libpam works first. The execution sandbox blocks
        # NETLINK_AUDIT even for a trivial permit stack, returning PAM_SYSTEM_ERR.
        baseline=cls.invoke("auth required pam_permit.so\n",cls.user)
        if baseline.stdout.strip()=="PAM_SETCRED_FAILED:4:0":
            cls.env["LD_PRELOAD"]=str(cls.compile("no_kernel_audit",AUDIT_FIXTURE))
            baseline=cls.invoke("auth required pam_permit.so\n",cls.user)
            print("Native PAM tests: kernel audit unavailable; test-only audit_open fixture active.")
        if baseline.stdout.strip()=="PAM_PROBE_UNAVAILABLE":
            raise unittest.SkipTest("pam_start_confdir unavailable")
        if baseline.returncode:
            raise RuntimeError("Native PAM baseline failed: "+baseline.stdout.strip())
    @classmethod
    def compile(cls,name,source):
        src=cls.path/(name+".c"); out=cls.path/(name+".so")
        src.write_text(source)
        subprocess.run(["cc","-shared","-fPIC",str(src),"-o",str(out)],check=True,capture_output=True)
        return out
    @classmethod
    def invoke(cls,stack,user,auth=False):
        cls.service.write_text(stack)
        cls.service.chmod(0o600)
        return subprocess.run([sys.executable,"-I","-c",AUTH_SOURCE if auth else h.PAM_CREDENTIAL_PROBE_SOURCE,
                               str(cls.path),user],env=cls.env,capture_output=True,text=True,timeout=15)
    def candidate(self,otp=0,fallback=7,old=False):
        stack=h.totp_pam_block(self.user)
        if old: stack=stack.replace("auth_err=ignore ignore=ignore default=die","auth_err=ignore default=die")
        return stack.replace("pam_google_authenticator.so noskewadj",f"{self.fixture} {otp}")+f"auth required {self.fixture} {fallback}\n"
    def test_old_policy_reproduces_cold_setcred_failure(self):
        result=self.invoke(self.candidate(old=True),self.user)
        self.assertNotEqual(result.returncode,0)
        self.assertTrue(result.stdout.startswith("PAM_SETCRED_FAILED:"),result.stdout)
    def test_corrected_cold_setcred_target(self):
        result=self.invoke(self.candidate(),self.user)
        self.assertEqual(result.stdout.strip(),"PAM_SETCRED_OK")
        self.assertEqual(result.returncode,0)
    def test_corrected_cold_setcred_fallback(self):
        result=self.invoke(self.candidate(),self.other)
        self.assertEqual(result.stdout.strip(),"PAM_SETCRED_OK")
        self.assertEqual(result.returncode,0)
    def test_valid_otp_auth_succeeds_even_if_password_stack_fails(self):
        self.assertEqual(self.invoke(self.candidate(otp=0),self.user,auth=True).returncode,0)
    def test_bad_or_ignored_otp_fails_even_if_password_stack_would_succeed(self):
        for status in (7,25):
            with self.subTest(status=status):
                self.assertNotEqual(self.invoke(self.candidate(otp=status,fallback=0),self.user,auth=True).returncode,0)
    def test_other_user_continues_original_auth(self):
        self.assertNotEqual(self.invoke(self.candidate(otp=0,fallback=7),self.other,auth=True).returncode,0)
        self.assertEqual(self.invoke(self.candidate(otp=7,fallback=0),self.other,auth=True).returncode,0)
    def test_real_authenticator_module_cold_setcred(self):
        available=any(pathlib.Path("/lib").glob("*/security/pam_google_authenticator.so")) or pathlib.Path("/lib/security/pam_google_authenticator.so").exists() or any(pathlib.Path("/usr/lib").glob("*/security/pam_google_authenticator.so"))
        if not available:
            if os.getenv("VPS_HARDEN_REQUIRE_REAL_PAM")=="1": self.fail("required real authenticator PAM module missing")
            self.skipTest("real Google Authenticator PAM module not installed locally; required in CI")
        stack=h.totp_pam_block(self.user)+"auth required pam_permit.so\n"
        for account in (self.user,self.other):
            with self.subTest(account=account):
                result=self.invoke(stack,account)
                self.assertEqual(result.stdout.strip(),"PAM_SETCRED_OK")
                self.assertEqual(result.returncode,0)
