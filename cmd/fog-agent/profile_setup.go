package main

import (
	"errors"
	"flag"
	"net/url"
	"runtime"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/update"
)

// Installation tests exercise state changes in a temporary directory
// without requiring an elevated Windows process to replace its ACL.
var restrictSetupStateDir = restrictStateDir

func addProfileSetupFlag(fs *flag.FlagSet) *string {
	return fs.String("profile-spkis", "", "comma-separated, administrator-approved Web SPKIs (64 lowercase hexadecimal characters each)")
}

func prepareSetupState(f commonFlags, list string, out *sayer) error {
	var pins []string
	if list != "" {
		var err error
		pins, err = enroll.ParseProfileSPKIs(list)
		if err != nil {
			return err
		}
		if *f.token != "" {
			return errors.New("--token is unavailable in credential profile mode")
		}
		if err := requireStoppedProfileService(); err != nil {
			return err
		}
		if runtime.GOOS != "windows" {
			out.say("setup cannot see here whether the agent runs: stop its service unit before you add approvals")
		}
	}
	if err := settleDir(*f.dir, *f.server != "", out); err != nil {
		return err
	}
	if len(pins) == 0 {
		_, err := prepareState(f, out)
		return err
	}
	root, err := enroll.Load(*f.dir)
	if err != nil {
		return err
	}
	_, enabled, err := root.Profiles()
	if err != nil {
		return err
	}
	if !enabled {
		if len(root.Cert) > 0 || root.Config.HostID != 0 {
			return errors.New("this agent is enrolled with one server: install or upgrade without the list first, then stop the agent " +
				"and run fog-agent profiles enable --spki <verified-web-spki>, then add the list with fog-agent setup --profile-spkis")
		}
		if err := checkProfileProbation(root); err != nil {
			return err
		}
	}
	server := root.Config.ServerURL
	if *f.server != "" {
		server = serverFlag(*f.server, out)
	}
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("credential profiles require an HTTPS server URL")
	}
	if err := restrictSetupStateDir(*f.dir); err != nil {
		return err
	}
	// The same trust rules as prepareState: before profile mode, setup settles
	// stored trust that no longer verifies the server, so a new fingerprint
	// or CA is not ignored.
	settle := openState
	if !enabled {
		settle = func(f commonFlags) (*enroll.State, error) { return settleTrust(f, out) }
	} else if root.HasTrust() && *f.caFingerprint != "" && *f.caPath == "" {
		out.say("the stored trust is kept and --ca-fingerprint was not checked; pass --ca to replace the trust")
	}
	st, err := settle(f)
	if err != nil {
		return err
	}
	approved, err := st.ProvisionProfiles(pins)
	if err != nil {
		return err
	}
	if !enabled && root.Key != nil {
		// The machine asked for enrollment and has no certificate yet. A
		// profile has its own key, so that request cannot be completed.
		out.say("credential profiles are on now: the earlier enrollment request of this computer is no longer used. " +
			"The agent sends a new request to each approved server; approve that one in Host Management")
	}
	if !enabled && st.Config.PendingToken != "" {
		st.Config.PendingToken = ""
		if err := st.SaveConfig(); err != nil {
			return err
		}
		out.say("the enrollment token kept from the earlier setup was removed: profile mode sends no token")
	}
	out.say("approved Web SPKIs:")
	for _, pin := range approved {
		out.say("  " + pin)
	}
	return nil
}

func requireStoppedProfileService() error {
	running, err := agentServiceRunning()
	if err != nil {
		return err
	}
	if running {
		return errors.New("stop the fog-agent service before enabling or provisioning credential profiles")
	}
	return nil
}

func checkProfileProbation(st *enroll.State) error {
	p, err := update.LoadProbation(st.DeviceDir())
	if err != nil {
		return err
	}
	if p != nil {
		return errors.New("finish the current binary update probation before enabling credential profiles")
	}
	return nil
}
