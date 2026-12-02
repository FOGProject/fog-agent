package directoryjoin

import "syscall"

// NativeError turns a NET_API_STATUS into something an admin can act on.
//
// The named ones are the failures worth expecting, and they are named
// because the generic text does not distinguish them: syscall.Errno renders
// 1355 as "The specified domain either does not exist or could not be
// contacted", which is right, but renders the NERR_* range (2100-2999) as an
// unknown error, and NERR_SetupAlreadyJoined is the single most likely thing
// to come back here. It has no build tag so every platform can render a
// status that the server or a Windows run reported.
func NativeError(status uint32) string {
	switch status {
	case 2691:
		return "already joined to a domain (NERR_SetupAlreadyJoined)"
	case 2692:
		return "not joined to a domain (NERR_SetupNotJoined)"
	case 2695:
		return "the computer name is not valid for this domain (NERR_InvalidWorkgroupName)"
	case 1326:
		return "the join credential was rejected (ERROR_LOGON_FAILURE)"
	case 1355:
		return "the domain does not exist or could not be contacted (ERROR_NO_SUCH_DOMAIN)"
	case 8557:
		return "the OU does not exist or the account may not create objects in it (ERROR_DS_NO_SUCH_OBJECT)"
	case 5:
		return "access denied; the join account lacks rights on the target OU (ERROR_ACCESS_DENIED)"
	case nerrUserExists:
		return "the computer object already exists and could not be reused (NERR_UserExists)"
	case 2732:
		// KB5020276: reuse is allowed only to the object's creator, a
		// domain admin, or an account the GPO "Domain controller: Allow
		// computer account re-use during domain join" lists. The advice
		// names the GPO, not domain admin: a domain admin join account
		// turns the reuse check off for every computer (forum 18344).
		return "the computer object exists and domain policy blocks this account from reusing it (NERR_AccountReuseBlockedByPolicy); list the join account in the GPO \"Domain controller: Allow computer account re-use during domain join\" (KB5020276), or delete the old computer object"
	}
	return syscall.Errno(status).Error()
}
