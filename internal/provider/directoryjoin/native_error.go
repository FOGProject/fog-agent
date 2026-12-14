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
		// 8557 is the machine account quota, not a missing OU (that is
		// 8240): an account without the Create Computer objects right may
		// join only ms-DS-MachineAccountQuota computers, 10 by default.
		return "the join account has created as many computer accounts as the domain allows it (ERROR_DS_MACHINE_ACCOUNT_QUOTA_EXCEEDED); delegate Create Computer objects on the OU to the join account"
	case 8240:
		return "the OU does not exist (ERROR_DS_NO_SUCH_OBJECT); check the OU on the host's Active Directory tab in FOG"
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

// JoinError is NativeError for a status NetJoinDomain returned. Only a join
// passes an OU, so only a join may blame one for status 2: LDAP "no such
// object" reaches NetJoinDomain as ERROR_FILE_NOT_FOUND, and the system text
// ("cannot find the file specified") names no file an admin could look for.
// The usual cause is an OU that does not exist, is not a full distinguished
// name, or whose DC= parts name a different domain from the one joined.
func JoinError(status uint32) string {
	if status == 2 {
		return "the OU was not found in the domain being joined (ERROR_FILE_NOT_FOUND); check the OU and the domain name on the host's Active Directory tab in FOG: the OU's DC= parts must spell the domain name, or leave the OU empty for the default Computers container"
	}
	return NativeError(status)
}
