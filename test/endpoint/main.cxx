//////////////////////////////////////////////////////////////////
//
// gktestep: minimal H.323 endpoint for the GnuGk test harness
//
// Registers with a gatekeeper (optionally with H.235 MD5 tokens and/or
// H.460.18/.19), places or answers one call, sends a generated tone as
// G.711 audio and reports what happened as JSON.
//
// This work is published under the GNU Public License version 2 (GPLv2)
// see file COPYING for details.
//
//////////////////////////////////////////////////////////////////

#include <ptlib.h>
#include <ptlib/pprocess.h>
#include <h323.h>
#include <h323pdu.h>
#include <gkclient.h>
#include <h235auth.h>
#ifdef H323_H460
#include <h460/h4601.h>
#endif
#ifdef H323_TLS
#include <openssl/ssl.h>
#endif
#include <math.h>
#include <set>
#include <vector>

////////////////////////////////////////////////////////////////
// audio channel that produces a paced 440 Hz tone and discards what it gets

class ToneChannel : public PChannel
{
	PCLASSINFO(ToneChannel, PChannel)
public:
	ToneChannel() : m_open(true), m_phase(0) { }

	virtual PBoolean IsOpen() const { return m_open; }
	virtual PBoolean Close() { m_open = false; return true; }

	virtual PBoolean Read(void * buf, PINDEX len)
	{
		if (!m_open)
			return false;
		short * samples = (short *)buf;
		for (PINDEX i = 0; i < len / 2; ++i) {
			samples[i] = (short)(8000 * sin(m_phase));
			m_phase += 2 * M_PI * 440 / 8000;
		}
		lastReadCount = len;
		m_pacing.Delay(len / 16);	// 8 kHz, 16 bit
		return true;
	}

	virtual PBoolean Write(const void *, PINDEX len)
	{
		if (!m_open)
			return false;
		lastWriteCount = len;
		m_pacing.Delay(len / 16);
		return true;
	}

private:
	bool m_open;
	double m_phase;
	PAdaptiveDelay m_pacing;
};

////////////////////////////////////////////////////////////////

////////////////////////////////////////////////////////////////
// MD5 authenticator that leaves the token out of some RAS messages, like endpoints that only sign
// RRQ and ARQ (eg. Cisco Access Token endpoints)

class SelectiveMD5 : public H235AuthSimpleMD5
{
	PCLASSINFO(SelectiveMD5, H235AuthSimpleMD5)
public:
	SelectiveMD5(const std::set<unsigned> & unsignedRAS) : m_unsignedRAS(unsignedRAS) { }

	virtual PObject * Clone() const { return new SelectiveMD5(*this); }

	virtual PBoolean IsSecuredPDU(unsigned rasPDU, PBoolean received) const
	{
		if (!received && m_unsignedRAS.count(rasPDU) > 0)
			return false;
		return H235AuthSimpleMD5::IsSecuredPDU(rasPDU, received);
	}

private:
	std::set<unsigned> m_unsignedRAS;
};

static bool RASTag(const PString & name, unsigned & tag)
{
	static const struct { const char * name; unsigned tag; } tags[] = {
		{ "RRQ", H225_RasMessage::e_registrationRequest },
		{ "URQ", H225_RasMessage::e_unregistrationRequest },
		{ "ARQ", H225_RasMessage::e_admissionRequest },
		{ "BRQ", H225_RasMessage::e_bandwidthRequest },
		{ "DRQ", H225_RasMessage::e_disengageRequest },
		{ "IRR", H225_RasMessage::e_infoRequestResponse },
	};
	for (unsigned i = 0; i < PARRAYSIZE(tags); ++i)
		if (name *= tags[i].name) {
			tag = tags[i].tag;
			return true;
		}
	return false;
}

#ifdef H323_SSL
// H.235.1 (Procedure I) that leaves out the token, or signs with a wrong password, in selected Q.931 messages
class SelectiveH2351 : public H2351_Authenticator
{
	PCLASSINFO(SelectiveH2351, H2351_Authenticator)
public:
	SelectiveH2351(const std::set<unsigned> & unsignedQ931, const std::set<unsigned> & wrongHashQ931)
		: m_unsignedQ931(unsignedQ931), m_wrongHashQ931(wrongHashQ931), m_wrongHash(false) { }

	virtual PObject * Clone() const { return new SelectiveH2351(*this); }

	// H323Plus asks this before it adds the token and again right before it calls Finalise() for the message
	virtual PBoolean IsSecuredSignalPDU(unsigned signalPDU, PBoolean received) const
	{
		if (!received) {
			m_wrongHash = m_wrongHashQ931.count(signalPDU) > 0;
			if (m_unsignedQ931.count(signalPDU) > 0)
				return false;
		}
		return H2351_Authenticator::IsSecuredSignalPDU(signalPDU, received);
	}

	virtual PBoolean Finalise(PBYTEArray & rawPDU)
	{
		if (!m_wrongHash)
			return H2351_Authenticator::Finalise(rawPDU);
		m_wrongHash = false;
		const PString rightPassword = password;
		password = "not-the-password";
		const PBoolean result = H2351_Authenticator::Finalise(rawPDU);
		password = rightPassword;
		return result;
	}

private:
	std::set<unsigned> m_unsignedQ931;
	std::set<unsigned> m_wrongHashQ931;
	mutable bool m_wrongHash;
};
#endif

// parse a list of Q.931 messages (Setup, Connect) into the H.225 message body tags
static bool Q931Tags(const PString & list, std::set<unsigned> & tags)
{
	const PStringArray names = list.Tokenise(",", false);
	for (PINDEX i = 0; i < names.GetSize(); ++i) {
		if (names[i].Trim() *= "Setup")
			tags.insert(H225_H323_UU_PDU_h323_message_body::e_setup);
		else if (names[i].Trim() *= "Connect")
			tags.insert(H225_H323_UU_PDU_h323_message_body::e_connect);
		else {
			cerr << "Unknown Q.931 message " << names[i] << endl;
			return false;
		}
	}
	return true;
}

// gatekeeper client that can turn its next keep-alive RRQ into an additive registration
class TestGatekeeper : public H323Gatekeeper
{
	PCLASSINFO(TestGatekeeper, H323Gatekeeper)
public:
	TestGatekeeper(H323EndPoint & ep, H323Transport * transport) : H323Gatekeeper(ep, transport) { }

	void AddAliasesOnNextRRQ(const PStringArray & aliases) { PWaitAndSignal lock(m_addMutex); m_addAliases = aliases; }
	bool AdditiveRRQSent() { PWaitAndSignal lock(m_addMutex); return m_additiveSent; }

	virtual void OnSendingPDU(PASN_Object & rawPDU)
	{
		H323Gatekeeper::OnSendingPDU(rawPDU);
		H225_RasMessage & ras = (H225_RasMessage &)rawPDU;
		if (ras.GetTag() != H225_RasMessage::e_registrationRequest)
			return;
		H225_RegistrationRequest & rrq = ras;
		PWaitAndSignal lock(m_addMutex);
		if (m_addAliases.IsEmpty() || !rrq.m_keepAlive)
			return;
		rrq.IncludeOptionalField(H225_RegistrationRequest::e_additiveRegistration);
		rrq.IncludeOptionalField(H225_RegistrationRequest::e_terminalAlias);
		rrq.m_terminalAlias.SetSize(m_addAliases.GetSize());
		for (PINDEX i = 0; i < m_addAliases.GetSize(); ++i)
			H323SetAliasAddress(m_addAliases[i], rrq.m_terminalAlias[i]);
		PTRACE(1, "GKTESTEP\tSending additive registration for " << setfill(',') << m_addAliases);
		m_addAliases.SetSize(0);
		m_additiveSent = true;
	}

private:
	PMutex m_addMutex;
	PStringArray m_addAliases;
	bool m_additiveSent = false;
};

struct CallStats {
	CallStats() : calledTON(-1), callingTON(-1), connected(false), h245Tunneling(false), cleared(false), q931Cause(0),
		rtpSent(0), rtpReceived(0), rtpReceivedAtPause(0), rtpReceivedAtResume(0), paused(false), durationMs(0) { }
	PString calledNumber;	// callee: called party number of the incoming Setup
	PString callingNumber;	// callee: calling party number of the incoming Setup
	int calledTON;	// callee: type of number of the called party number IE, -1 without the IE
	int callingTON;	// callee: type of number of the calling party number IE, -1 without the IE
	PString display;	// callee: Display IE of the incoming Setup, caller: Display IE of the Connect
	PString sourceAliases;	// callee: sourceAddress of the Setup-UUIE, comma separated
	PString userInput;	// user input received from the other side (H.245 UserInputIndication or Q.931 keypad)
	PString encryption;	// media encryption H323Plus reports for the call, eg. "rx:AES128,tx:AES128"
	bool connected;
	bool h245Tunneling;
	bool cleared;
	PString endReason;
	unsigned q931Cause;
	DWORD rtpSent;
	DWORD rtpReceived;
	DWORD rtpReceivedAtPause;	// --pause-after: received when we sent the empty capability set
	DWORD rtpReceivedAtResume;	// --pause-after: received when we sent the full capability set again
	bool paused;	// --pause-after: the pause and resume were sent
	bool fastStart = false;	// the media channels were opened with fastStart
	bool mediaTunneled = false;	// H.460.26: the media goes over the TCP connection to the gatekeeper
	PInt64 durationMs;
	PString txCodec;	// audio codec we send, eg. "G.711-uLaw-64k"
	PString rxCodec;	// audio codec we receive
};

// T.120 test support (H323Plus is built without T.120): with --t120 the endpoint puts a T.120 capability into
// its capability set and opens a T.120 data channel (separate LAN stack) once the call is established.
// Both sides record what they saw of it.
// With --t120-ack the endpoint accepts a T.120 channel it receives with its own OpenLogicalChannelAck,
// --t120-address is the separate stack address it puts into its OLC or OLCAck, with --t120-connect it connects to
// the separate stack address in a T.120 OLC it receives or in the OLCAck for its own channel, sends "version" and
// records the answer.
static PMutex t120Mutex;
static bool t120Offer = false;
static PString t120Address;	// separate stack address for our OLC / OLCAck (default: signaling IP, port 1503)
static bool t120Ack = false;
static bool t120Encrypted = false;	// open the T.120 channel as encrypted (H.235 media) channel
static bool t120Connect = false;
static bool t120Connected = false;	// the connection to the separate stack address in the OLC / OLCAck worked
static PString t120Reply;	// what came back on that connection
static bool t120CapReceived = false;	// the remote capability set had a T.120 capability
static bool t120OlcReceived = false;	// the remote opened a T.120 channel
static bool t120OlcRejected = false;	// our T.120 channel was rejected
static const unsigned T120ChannelNumber = 4000;	// away from the numbers H323Plus uses
static const unsigned T120CapabilityNumber = 4000;

static bool IsT120Data(const H245_DataType & dataType)
{
	if (dataType.GetTag() == H245_DataType::e_h235Media) {	// encrypted (--t120-encrypted)
		const H245_H235Media & media = dataType;
		if (media.m_mediaType.GetTag() != H245_H235Media_mediaType::e_data)
			return false;
		const H245_DataApplicationCapability & data = media.m_mediaType;
		return data.m_application.GetTag() == H245_DataApplicationCapability_application::e_t120;
	}
	if (dataType.GetTag() != H245_DataType::e_data)
		return false;
	const H245_DataApplicationCapability & data = dataType;
	return data.m_application.GetTag() == H245_DataApplicationCapability_application::e_t120;
}

static void SetT120Data(H245_DataApplicationCapability & data)
{
	data.m_application.SetTag(H245_DataApplicationCapability_application::e_t120);
	H245_DataProtocolCapability & protocol = data.m_application;
	protocol.SetTag(H245_DataProtocolCapability::e_separateLANStack);
	data.m_maxBitRate = 640;
}

// caller: Display IE of the last Connect
static PMutex connectDisplayMutex;
static PString connectDisplay;

// --h245-address: the H.245 address to announce in the CallProceeding (eg. to test what the gatekeeper connects to)
static PString announcedH245Address;

static PBYTEArray forcedCallID;	// --call-id
static int natInstruct = -1;	// --nat-instruct

// --answer-own-call: a hostile caller that answers its own call with this message (CallProceeding, Alerting or Connect)
static PString answerOwnCall;
static bool answerFrom2ndConnection = false;	// --answer-2nd-connection: pick up the own call like a H.460.18 callee

class TestConnection : public H323Connection
{
	PCLASSINFO(TestConnection, H323Connection)
public:
	TestConnection(H323EndPoint & ep, unsigned callReference) : H323Connection(ep, callReference) { }

	// caller: use the call identifier given with --call-id and the H.460.24 strategy given with --nat-instruct
	virtual PBoolean OnSendSignalSetup(H323SignalPDU & pdu)
	{
		if (forcedCallID.GetSize() == 16) {
			H225_Setup_UUIE & setup = pdu.m_h323_uu_pdu.m_h323_message_body;
			setup.IncludeOptionalField(H225_Setup_UUIE::e_callIdentifier);
			setup.m_callIdentifier.m_guid.SetValue(forcedCallID);
			PTRACE(1, "GKTESTEP\tSending the Setup with call identifier " << setup.m_callIdentifier.m_guid);
		}
#ifdef H323_H460
		if (natInstruct >= 0) {
			H225_Setup_UUIE & setup = pdu.m_h323_uu_pdu.m_h323_message_body;
			setup.IncludeOptionalField(H225_Setup_UUIE::e_supportedFeatures);
			H460_FeatureStd h46024(24);
			h46024.Add(8, H460_FeatureContent((unsigned)natInstruct, 8));	// NATInstruct
			const PINDEX size = setup.m_supportedFeatures.GetSize();
			setup.m_supportedFeatures.SetSize(size + 1);
			setup.m_supportedFeatures[size] = h46024;
		}
#endif
		if (!answerOwnCall.IsEmpty() && answerFrom2ndConnection)
			PThread::Create(PCREATE_NOTIFIER(AnswerFrom2ndConnection), 0, PThread::AutoDeleteThread);
		return H323Connection::OnSendSignalSetup(pdu);
	}

	// caller: with --answer-own-call answer the call ourselves as soon as the callee rings
	virtual PBoolean OnReceivedAlerting(const H323SignalPDU & pdu)
	{
		if (!answerOwnCall.IsEmpty() && !answerFrom2ndConnection)
			SendOwnAnswer(*signallingChannel);
		return H323Connection::OnReceivedAlerting(pdu);
	}

	// the feature set names a feature, but not H.460.19
	static void SetAnswerFeatures(H225_FeatureSet & featureSet)
	{
		featureSet.IncludeOptionalField(H225_FeatureSet::e_neededFeatures);
		featureSet.m_neededFeatures.SetSize(1);
		H225_GenericIdentifier & id = featureSet.m_neededFeatures[0].m_id;
		id.SetTag(H225_GenericIdentifier::e_standard);
		(PASN_Integer &)id = 26;
	}

	void SendOwnAnswer(H323Transport & transport)
	{
		H323SignalPDU answer;
		if (answerOwnCall *= "CallProceeding") {
			H225_CallProceeding_UUIE & body = answer.BuildCallProceeding(*this);
			body.IncludeOptionalField(H225_CallProceeding_UUIE::e_featureSet);
			SetAnswerFeatures(body.m_featureSet);
		} else if (answerOwnCall *= "Alerting") {
			H225_Alerting_UUIE & body = answer.BuildAlerting(*this);
			body.IncludeOptionalField(H225_Alerting_UUIE::e_featureSet);
			SetAnswerFeatures(body.m_featureSet);
		} else {
			H225_Connect_UUIE & body = answer.BuildConnect(*this);
			body.IncludeOptionalField(H225_Connect_UUIE::e_featureSet);
			SetAnswerFeatures(body.m_featureSet);
		}
		PTRACE(1, "GKTESTEP\tAnswering our own call with " << answerOwnCall);
		answer.Write(transport);
	}

	// send the H.460.18 Facility for our own call on a new connection, then answer on it
	PDECLARE_NOTIFIER(PThread, TestConnection, AnswerFrom2ndConnection);

	virtual PBoolean OnSendCallProceeding(H323SignalPDU & pdu)
	{
		if (!announcedH245Address.IsEmpty()) {
			H225_CallProceeding_UUIE & proceeding = pdu.m_h323_uu_pdu.m_h323_message_body;
			PIPSocket::Address ip(announcedH245Address.Left(announcedH245Address.Find(':')));
			WORD port = (WORD)announcedH245Address.Mid(announcedH245Address.Find(':') + 1).AsUnsigned();
			proceeding.IncludeOptionalField(H225_CallProceeding_UUIE::e_h245Address);
			H323TransportAddress(ip, port).SetPDU(proceeding.m_h245Address);
			PTRACE(1, "GKTESTEP\tAnnouncing H.245 address " << announcedH245Address << " in the CallProceeding");
		}
		return H323Connection::OnSendCallProceeding(pdu);
	}

	// media was opened with fastStart (and not with H.245 OpenLogicalChannels)
	bool UsedFastStart() const { return fastStartState == FastStartAcknowledged; }

	// caller: the Display IE the called side (or the gatekeeper) put into the Connect
	virtual PBoolean OnReceivedSignalConnect(const H323SignalPDU & pdu)
	{
		{
			PWaitAndSignal lock(connectDisplayMutex);
			connectDisplay = pdu.GetQ931().GetDisplayName();
		}
		return H323Connection::OnReceivedSignalConnect(pdu);
	}

	virtual void OnSendCapabilitySet(H245_TerminalCapabilitySet & pdu)
	{
		H323Connection::OnSendCapabilitySet(pdu);
		if (!t120Offer)
			return;
		pdu.IncludeOptionalField(H245_TerminalCapabilitySet::e_capabilityTable);
		PINDEX n = pdu.m_capabilityTable.GetSize();
		pdu.m_capabilityTable.SetSize(n + 1);
		H245_CapabilityTableEntry & entry = pdu.m_capabilityTable[n];
		entry.m_capabilityTableEntryNumber = T120CapabilityNumber;
		entry.IncludeOptionalField(H245_CapabilityTableEntry::e_capability);
		entry.m_capability.SetTag(H245_Capability::e_receiveAndTransmitDataApplicationCapability);
		SetT120Data(entry.m_capability);
		if (pdu.HasOptionalField(H245_TerminalCapabilitySet::e_capabilityDescriptors)
			&& pdu.m_capabilityDescriptors.GetSize() > 0) {
			H245_CapabilityDescriptor & descriptor = pdu.m_capabilityDescriptors[0];
			descriptor.IncludeOptionalField(H245_CapabilityDescriptor::e_simultaneousCapabilities);
			PINDEX a = descriptor.m_simultaneousCapabilities.GetSize();
			descriptor.m_simultaneousCapabilities.SetSize(a + 1);
			descriptor.m_simultaneousCapabilities[a].SetSize(1);
			descriptor.m_simultaneousCapabilities[a][0] = T120CapabilityNumber;
		}
	}

	virtual PBoolean OnH245Request(const H323ControlPDU & pdu)
	{
		const H245_RequestMessage & request = pdu;
		if (request.GetTag() == H245_RequestMessage::e_terminalCapabilitySet) {
			const H245_TerminalCapabilitySet & tcs = request;
			for (PINDEX i = 0; i < tcs.m_capabilityTable.GetSize(); ++i) {
				const H245_CapabilityTableEntry & entry = tcs.m_capabilityTable[i];
				if (entry.HasOptionalField(H245_CapabilityTableEntry::e_capability)
					&& entry.m_capability.GetTag() == H245_Capability::e_receiveAndTransmitDataApplicationCapability) {
					const H245_DataApplicationCapability & data = entry.m_capability;
					if (data.m_application.GetTag() == H245_DataApplicationCapability_application::e_t120) {
						PWaitAndSignal lock(t120Mutex);
						t120CapReceived = true;
					}
				}
			}
		} else if (request.GetTag() == H245_RequestMessage::e_openLogicalChannel) {
			const H245_OpenLogicalChannel & olc = request;
			if (IsT120Data(olc.m_forwardLogicalChannelParameters.m_dataType)) {
				PTRACE(1, "GKTESTEP\tReceived T.120 OpenLogicalChannel " << olc.m_forwardLogicalChannelNumber);
				{
					PWaitAndSignal lock(t120Mutex);
					t120OlcReceived = true;
				}
				if (t120Connect && olc.HasOptionalField(H245_OpenLogicalChannel::e_separateStack))
					ConnectT120(olc.m_separateStack);
				if (t120Ack) {
					// accept it ourselves, H323Plus would reject it
					H323ControlPDU ack;
					H245_OpenLogicalChannelAck & olca = ack.BuildOpenLogicalChannelAck(olc.m_forwardLogicalChannelNumber);
					olca.IncludeOptionalField(H245_OpenLogicalChannelAck::e_separateStack);
					SetSeparateStack(olca.m_separateStack);
					PTRACE(1, "GKTESTEP\tAccepting T.120 channel " << olc.m_forwardLogicalChannelNumber);
					WriteControlPDU(ack);
					return true;
				}
			}
		}
		return H323Connection::OnH245Request(pdu);
	}

	virtual PBoolean OnH245Response(const H323ControlPDU & pdu)
	{
		const H245_ResponseMessage & response = pdu;
		// the answer to our own T.120 channel, which H323Plus doesn't know about
		if (response.GetTag() == H245_ResponseMessage::e_openLogicalChannelReject) {
			const H245_OpenLogicalChannelReject & olcr = response;
			if (olcr.m_forwardLogicalChannelNumber == T120ChannelNumber) {
				PTRACE(1, "GKTESTEP\tT.120 channel rejected");
				PWaitAndSignal lock(t120Mutex);
				t120OlcRejected = true;
				return true;
			}
		}
		if (response.GetTag() == H245_ResponseMessage::e_openLogicalChannelAck) {
			const H245_OpenLogicalChannelAck & olca = response;
			if (olca.m_forwardLogicalChannelNumber == T120ChannelNumber) {
				PTRACE(1, "GKTESTEP\tT.120 channel accepted");
				if (t120Connect && olca.HasOptionalField(H245_OpenLogicalChannelAck::e_separateStack))
					ConnectT120(olca.m_separateStack);
				return true;
			}
		}
		return H323Connection::OnH245Response(pdu);
	}

	// separate stack address for our T.120 OLC or OLCAck: --t120-address or the signaling IP, port 1503
	// (set directly, H323TransportAddress can't do 0.0.0.0)
	void SetSeparateStack(H245_NetworkAccessParameters & sepStack)
	{
		PIPSocket::Address ip;
		WORD port;
		GetSignallingChannel()->GetLocalAddress().GetIpAndPort(ip, port);
		port = 1503;
		if (!t120Address.IsEmpty()) {
			ip = PIPSocket::Address(t120Address.Left(t120Address.Find(':')));
			port = (WORD)t120Address.Mid(t120Address.Find(':') + 1).AsUnsigned();
		}
		sepStack.m_networkAddress.SetTag(H245_NetworkAccessParameters_networkAddress::e_localAreaAddress);
		H245_TransportAddress & addr = (H245_TransportAddress &)sepStack.m_networkAddress;
		addr.SetTag(H245_TransportAddress::e_unicastAddress);
		H245_UnicastAddress & unicast = addr;
		unicast.SetTag(H245_UnicastAddress::e_iPAddress);
		H245_UnicastAddress_iPAddress & ipv4 = unicast;
		ipv4.m_network.SetValue((const BYTE *)ip.GetPointer(), 4);
		ipv4.m_tsapIdentifier = port;
	}

	// connect to the separate stack address in a received T.120 OLC or in the OLCAck for our T.120 channel,
	// send a status port command and keep what comes back within 2 seconds
	void ConnectT120(const H245_NetworkAccessParameters & sepStack)
	{
		if (sepStack.m_networkAddress.GetTag() != H245_NetworkAccessParameters_networkAddress::e_localAreaAddress)
			return;
		H323TransportAddress addr((const H245_TransportAddress &)sepStack.m_networkAddress);
		PIPSocket::Address ip;
		WORD port;
		if (!addr.GetIpAndPort(ip, port))
			return;
		PTCPSocket socket(port);
		socket.SetReadTimeout(2000);
		if (!socket.Connect(ip)) {
			PTRACE(1, "GKTESTEP\tT.120 connection to " << addr << " failed");
			return;
		}
		PTRACE(1, "GKTESTEP\tT.120 connection to " << addr);
		{
			PWaitAndSignal lock(t120Mutex);
			t120Connected = true;
		}
		socket.WriteString("version\r\n");
		PString reply;
		char buffer[1024];
		while (reply.GetLength() < 1000 && socket.Read(buffer, sizeof(buffer))) {
			// the status port starts with telnet option negotiation, keep the JSON result printable
			for (PINDEX i = 0; i < socket.GetLastReadCount(); ++i) {
				const unsigned char c = (unsigned char)buffer[i];
				reply += (c >= 0x20 && c < 0x7f) || c == '\n' ? (char)c : '.';
			}
		}
		PTRACE(1, "GKTESTEP\tT.120 connection answered: " << reply);
		PWaitAndSignal lock(t120Mutex);
		t120Reply = reply;
	}

	// open a T.120 data channel (with a separate LAN stack address nobody listens on, no T.120 data is sent)
	void OpenT120Channel()
	{
		H323ControlPDU pdu;
		H245_OpenLogicalChannel & olc = pdu.BuildOpenLogicalChannel(T120ChannelNumber);
		if (t120Encrypted) {
			olc.m_forwardLogicalChannelParameters.m_dataType.SetTag(H245_DataType::e_h235Media);
			H245_H235Media & media = olc.m_forwardLogicalChannelParameters.m_dataType;
			media.m_mediaType.SetTag(H245_H235Media_mediaType::e_data);
			SetT120Data(media.m_mediaType);
		} else {
			olc.m_forwardLogicalChannelParameters.m_dataType.SetTag(H245_DataType::e_data);
			SetT120Data(olc.m_forwardLogicalChannelParameters.m_dataType);
		}
		olc.m_forwardLogicalChannelParameters.m_multiplexParameters.SetTag(
			H245_OpenLogicalChannel_forwardLogicalChannelParameters_multiplexParameters::e_h2250LogicalChannelParameters);
		H245_H2250LogicalChannelParameters & params = olc.m_forwardLogicalChannelParameters.m_multiplexParameters;
		params.m_sessionID = 3;
		olc.IncludeOptionalField(H245_OpenLogicalChannel::e_reverseLogicalChannelParameters);
		olc.m_reverseLogicalChannelParameters.m_dataType = olc.m_forwardLogicalChannelParameters.m_dataType;
		olc.IncludeOptionalField(H245_OpenLogicalChannel::e_separateStack);
		SetSeparateStack(olc.m_separateStack);
		PTRACE(1, "GKTESTEP\tOpening T.120 channel " << T120ChannelNumber);
		WriteControlPDU(pdu);
	}
};

void TestConnection::AnswerFrom2ndConnection(PThread &, INT)
{
	PThread::Sleep(500);	// let the gatekeeper process the Setup
	H323TransportTCP transport(endpoint);
	H323TransportSecurity noTLS;
	transport.InitialiseSecurity(&noTLS);
	if (!transport.SetRemoteAddress(GetSignallingChannel()->GetRemoteAddress()) || !transport.Connect()) {
		PTRACE(1, "GKTESTEP\t2nd connection failed");
		return;
	}
	H323SignalPDU facility;
	facility.BuildFacility(*this, false, H225_FacilityReason::e_undefinedReason);
	((H225_Facility_UUIE &)facility.m_h323_uu_pdu.m_h323_message_body).m_reason.SetTag(H225_FacilityReason::e_undefinedReason);
	facility.Write(transport);
	H323SignalPDU setup;
	transport.SetReadTimeout(2000);
	if (!setup.Read(transport)) {
		PTRACE(1, "GKTESTEP\tNo Setup on the 2nd connection");
		return;
	}
	PTRACE(1, "GKTESTEP\tReceived " << setup.GetQ931().GetMessageTypeName() << " on the 2nd connection");
	SendOwnAnswer(transport);
	PThread::Sleep(1000);
}

class TestEndPoint : public H323EndPoint
{
	PCLASSINFO(TestEndPoint, H323EndPoint)
public:
	enum TokenType { NoTokens, MD5Tokens, H2351Tokens };

	TestEndPoint() : m_rrqConfirmed(false), m_rrqRejected(false), m_tokens(NoTokens), m_fullQ931(false), m_answerDelay(0),
		m_mediaEncryption(false) { }

	// how to refuse incoming calls: "busy" (user busy, Q.931 cause 17), "denied" (call rejected, 21) or empty
	void SetReject(const PString & reject) { m_reject = reject; }
	// ring for this long before answering
	void SetAnswerDelay(unsigned ms) { m_answerDelay = ms; }

	// answer a pending call once its answer delay is over, called regularly from the main loop
	void Poll()
	{
		PString token;
		{
			PWaitAndSignal lock(m_mutex);
			if (m_pendingAnswer.IsEmpty() || PTime() < m_answerAt)
				return;
			token = m_pendingAnswer;
			m_pendingAnswer = PString::Empty();
		}
		H323Connection * connection = FindConnectionWithLock(token);
		if (connection != NULL) {
			PTRACE(1, "GKTESTEP\tAnswering call " << token << " after the delay");
			connection->AnsweringCall(H323Connection::AnswerCallNow);
			connection->Unlock();
		}
	}

	void SetBadQ931(const std::set<unsigned> & unsignedQ931, const std::set<unsigned> & wrongHashQ931)
		{ m_unsignedQ931 = unsignedQ931; m_wrongHashQ931 = wrongHashQ931; }
	void UseTokens(TokenType tokens, bool fullQ931) { m_tokens = tokens; m_fullQ931 = fullQ931; }
	void SetUnsignedRAS(const std::set<unsigned> & unsignedRAS) { m_unsignedRAS = unsignedRAS; }

	virtual H323Connection * CreateConnection(unsigned callReference)
	{
		return new TestConnection(*this, callReference);
	}

	virtual H323Gatekeeper * CreateGatekeeper(H323Transport * transport)
	{
		return new TestGatekeeper(*this, transport);
	}

	// RAS: only offer the selected token type, the harness tests that and nothing else
	virtual H235Authenticators CreateAuthenticators()
	{
		H235Authenticators auths;
		if (m_tokens == MD5Tokens)
			auths.Append(new SelectiveMD5(m_unsignedRAS));
#ifdef H323_SSL
		if (m_tokens == H2351Tokens)
			auths.Append(NewH2351());
#endif
		return auths;
	}

	// call signaling: H.235.1 tokens (Setup, or all Q.931 messages with --full-q931), nothing for MD5.
	// Builds the authenticator itself instead of calling H323EndPoint::CreateEPAuthenticators(): that
	// one instantiates every registered authenticator, including H.235.6 media encryption, which spends
	// many seconds generating Diffie-Hellman parameters for each call when H323Plus has H.235 enabled.
	virtual H235Authenticators CreateEPAuthenticators()
	{
		if (m_mediaEncryption)
			return H323EndPoint::CreateEPAuthenticators();	// the H.235.6 Diffie-Hellman authenticators
		H235Authenticators auths;
#ifdef H323_SSL
		if (m_tokens == H2351Tokens && !m_epPassword.IsEmpty()) {
			H235Authenticator * auth = NewH2351();
			H323Gatekeeper * gk = GetGatekeeper();
			if (gk != NULL && IsRegisteredWithGatekeeper()) {	// same IDs as H323EndPoint::CreateEPAuthenticators()
				auth->SetLocalId(gk->GetEndpointIdentifier());
				PString gkID = gk->GetName();
				if (gkID.Find('@') != P_MAX_INDEX)
					gkID = gkID.Left(gkID.Find('@'));
				auth->SetRemoteId(gkID);
			} else {
				auth->SetLocalId(GetLocalUserName());
			}
			auth->SetPassword(m_epPassword);
			auths.Append(auth);
		}
#endif
		return auths;
	}

	void SetEPPassword(const PString & password) { m_epPassword = password; }

	// H.235.1 on the call signaling is hop by hop: messages from the gatekeeper are signed with our own
	// password and the gatekeeper's ID as sendersID
	virtual PBoolean OnCallAuthentication(const PString & username, PString & password)
	{
		H323Gatekeeper * gk = GetGatekeeper();
		PString gkID = gk ? gk->GetName() : PString::Empty();	// eg. "GnuGkTest@ip$10.99.0.1:1719"
		if (gkID.Find('@') != P_MAX_INDEX)
			gkID = gkID.Left(gkID.Find('@'));
		if (m_epPassword.IsEmpty() || username != gkID) {
			PTRACE(1, "GKTESTEP\tNo password for call authentication of " << username);
			return false;
		}
		password = m_epPassword;
		return true;
	}

	// user input from the other side, however it was sent (the default tone handler would turn a tone into
	// a string as well and count it twice)
	virtual void OnUserInputString(H323Connection &, const PString & value)
	{
		PTRACE(1, "GKTESTEP\tUser input string " << value);
		PWaitAndSignal lock(m_mutex);
		m_stats.userInput += value;
	}

	virtual void OnUserInputTone(H323Connection &, char tone, unsigned, unsigned, unsigned)
	{
		PTRACE(1, "GKTESTEP\tUser input tone " << tone);
		PWaitAndSignal lock(m_mutex);
		m_stats.userInput += tone;
	}

#ifdef H323_H235
	virtual void OnMediaEncryption(unsigned session, H323Channel::Directions dir, const PString & cipher)
	{
		PTRACE(1, "GKTESTEP\tMedia encryption session " << session << " " << dir << " " << cipher);
		PWaitAndSignal lock(m_mutex);
		if (!m_stats.encryption.IsEmpty())
			m_stats.encryption += ",";
		m_stats.encryption += PString(dir == H323Channel::IsReceiver ? "rx:" : "tx:") + cipher;
	}
#endif

	// --h235-media: offer H.235.6 media encryption in the call signaling
	void UseMediaEncryption(bool use) { m_mediaEncryption = use; }

	// --pause-after: the RTP counter when the pause / the resume was sent
	void MarkPause(bool resume)
	{
		PWaitAndSignal lock(m_mutex);
		if (resume) {
			m_stats.rtpReceivedAtResume = m_stats.rtpReceived;
			m_stats.paused = true;
		} else {
			m_stats.rtpReceivedAtPause = m_stats.rtpReceived;
		}
	}

	virtual void OnRegistrationConfirm(const H323TransportAddress & rasAddress)
	{
		H323EndPoint::OnRegistrationConfirm(rasAddress);
		PWaitAndSignal lock(m_mutex);
		m_rrqConfirmed = true;
	}

	virtual void OnRegistrationReject()
	{
		H323EndPoint::OnRegistrationReject();
		PWaitAndSignal lock(m_mutex);
		m_rrqRejected = true;
	}

	virtual H323Connection::AnswerCallResponse OnAnswerCall(H323Connection & connection, const PString & caller,
		const H323SignalPDU & setup, H323SignalPDU &)
	{
		{
			PWaitAndSignal lock(m_mutex);
			unsigned plan = 0, type = 0;
			if (setup.GetQ931().GetCalledPartyNumber(m_stats.calledNumber, &plan, &type))
				m_stats.calledTON = (int)type;
			if (setup.GetQ931().GetCallingPartyNumber(m_stats.callingNumber, &plan, &type))
				m_stats.callingTON = (int)type;
			m_stats.display = setup.GetQ931().GetDisplayName();
			if (setup.m_h323_uu_pdu.m_h323_message_body.GetTag() == H225_H323_UU_PDU_h323_message_body::e_setup) {
				const H225_Setup_UUIE & uuie = setup.m_h323_uu_pdu.m_h323_message_body;
				if (uuie.HasOptionalField(H225_Setup_UUIE::e_sourceAddress)) {
					PStringStream names;
					names << setfill(',') << H323GetAliasAddressStrings(uuie.m_sourceAddress);
					m_stats.sourceAliases = names;
				}
			}
		}
		if (m_reject == "busy") {
			PTRACE(1, "GKTESTEP\tRejecting call from " << caller << " as busy");
			connection.SetCallEndReason(H323Connection::EndedByLocalBusy);
			return H323Connection::AnswerCallDenied;
		}
		if (m_reject == "denied") {
			PTRACE(1, "GKTESTEP\tRejecting call from " << caller);
			return H323Connection::AnswerCallDenied;
		}
		if (m_answerDelay > 0) {
			PTRACE(1, "GKTESTEP\tRinging, answering call from " << caller << " in " << m_answerDelay << " ms");
			PWaitAndSignal lock(m_mutex);
			m_pendingAnswer = connection.GetCallToken();
			m_answerAt = PTime() + PTimeInterval(m_answerDelay);
			return H323Connection::AnswerCallPending;
		}
		PTRACE(1, "GKTESTEP\tAnswering call from " << caller);
		return H323Connection::AnswerCallNow;
	}

	virtual void OnConnectionEstablished(H323Connection & connection, const PString & token)
	{
		PTRACE(1, "GKTESTEP\tCall established " << token);
		PWaitAndSignal lock(m_mutex);
		m_token = token;
		m_stats.connected = true;
		// without a separate H.245 channel the control channel is the signaling channel
		m_stats.h245Tunneling = (&connection.GetControlChannel() == connection.GetSignallingChannel());
		m_connectTime = PTime();
		TestConnection * testConnection = dynamic_cast<TestConnection *>(&connection);
		if (testConnection)
			m_stats.fastStart = testConnection->UsedFastStart();
		if (t120Offer && testConnection)
			testConnection->OpenT120Channel();
	}

	virtual void OnConnectionCleared(H323Connection & connection, const PString & token)
	{
		PWaitAndSignal lock(m_mutex);
		if (m_token.IsEmpty())
			m_token = token;	// call failed before it was established
		if (token != m_token)
			return;
		m_stats.cleared = true;
		PStringStream reason;
		reason << connection.GetCallEndReason();
		m_stats.endReason = reason;
		m_stats.q931Cause = connection.GetQ931Cause();
		if (m_stats.connected)
			m_stats.durationMs = (PTime() - m_connectTime).GetMilliSeconds();
		PTRACE(1, "GKTESTEP\tCall cleared: " << m_stats.endReason);
	}

	virtual PBoolean OpenAudioChannel(H323Connection &, PBoolean, unsigned, H323AudioCodec & codec)
	{
		codec.SetSilenceDetectionMode(H323AudioCodec::NoSilenceDetection);
		return codec.AttachChannel(new ToneChannel, true);
	}

	// remember the RTP counters while the call is up, the sessions are gone after clearing
	void UpdateRTPStats()
	{
		PString token;
		{
			PWaitAndSignal lock(m_mutex);
			if (!m_stats.connected || m_stats.cleared)
				return;
			token = m_token;
		}
		H323Connection * connection = FindConnectionWithLock(token);
		if (connection == NULL)
			return;
		RTP_Session * session = connection->GetSession(RTP_Session::DefaultAudioSessionID);
		if (session != NULL) {
			PWaitAndSignal lock(m_mutex);
			m_stats.rtpSent = session->GetPacketsSent();
			m_stats.rtpReceived = session->GetPacketsReceived();
		}
		H323Channel * tx = connection->FindChannel(RTP_Session::DefaultAudioSessionID, false);
		H323Channel * rx = connection->FindChannel(RTP_Session::DefaultAudioSessionID, true);
		{
			PWaitAndSignal lock(m_mutex);
#ifdef H323_H46026
			m_stats.mediaTunneled = connection->H46026IsMediaTunneled();
#endif
			if (tx != NULL)
				m_stats.txCodec = tx->GetCapability().GetFormatName();
			if (rx != NULL)
				m_stats.rxCodec = rx->GetCapability().GetFormatName();
		}
		connection->Unlock();
	}

	// a call is over: keep its stats and get ready for the next one
	void FinishCall()
	{
		PWaitAndSignal lock(m_mutex);
		m_finished.push_back(m_stats);
		m_stats = CallStats();
		m_token = PString::Empty();
	}
	std::vector<CallStats> GetFinished() { PWaitAndSignal lock(m_mutex); return m_finished; }

	bool IsConfirmed() { PWaitAndSignal lock(m_mutex); return m_rrqConfirmed; }
	bool IsRejected() { PWaitAndSignal lock(m_mutex); return m_rrqRejected; }
	CallStats GetStats() { PWaitAndSignal lock(m_mutex); return m_stats; }
	PString GetToken() { PWaitAndSignal lock(m_mutex); return m_token; }

private:
	PMutex m_mutex;
	bool m_rrqConfirmed;
	bool m_rrqRejected;
	TokenType m_tokens;
	bool m_fullQ931;
	std::set<unsigned> m_unsignedRAS;
	std::set<unsigned> m_unsignedQ931;
	std::set<unsigned> m_wrongHashQ931;
	PString m_epPassword;
	PString m_reject;
	unsigned m_answerDelay;
	bool m_mediaEncryption;
	PString m_pendingAnswer;
	PTime m_answerAt;

#ifdef H323_SSL
	H235Authenticator * NewH2351()
	{
		H2351_Authenticator * auth = new SelectiveH2351(m_unsignedQ931, m_wrongHashQ931);
		auth->FullQ931Checking(m_fullQ931);
		return auth;
	}
#endif
	PString m_token;
	PTime m_connectTime;
	CallStats m_stats;
	std::vector<CallStats> m_finished;
};

////////////////////////////////////////////////////////////////

class GkTestEp : public PProcess
{
	PCLASSINFO(GkTestEp, PProcess)
public:
	GkTestEp() : PProcess("GnuGk", "gktestep", 1, 0, AlphaCode, 1) { }
	void Main();
};

PCREATE_PROCESS(GkTestEp);

static PString JSONString(const PString & s)
{
	PString r = "\"";
	for (PINDEX i = 0; i < s.GetLength(); ++i) {
		char c = s[i];
		if (c == '"' || c == '\\')
			r += '\\';
		if ((unsigned char)c >= 0x20)
			r += c;
	}
	return r + "\"";
}

static bool WaitFor(bool (*cond)(TestEndPoint &), TestEndPoint & ep, unsigned ms)
{
	for (unsigned waited = 0; waited < ms; waited += 50) {
		if (cond(ep))
			return true;
		PThread::Sleep(50);
		ep.Poll();
		ep.UpdateRTPStats();
	}
	return cond(ep);
}

static bool Registered(TestEndPoint & ep) { return ep.IsConfirmed() || ep.IsRejected(); }
static bool Connected(TestEndPoint & ep) { CallStats s = ep.GetStats(); return s.connected || s.cleared; }
static bool Cleared(TestEndPoint & ep) { return ep.GetStats().cleared; }

// keep an established call up for holdMs (or until it is cleared) and do what was asked for during the call:
// --user-input after 1 second, --pause-after
static void HoldCall(TestEndPoint & ep, PArgList & args, unsigned holdMs)
{
	const PTime start;
	const PInt64 pauseAt = args.HasOption("pause-after") ? args.GetOptionString("pause-after").AsUnsigned() * 1000 : -1;
	bool inputSent = !args.HasOption("user-input"), pauseSent = (pauseAt < 0), resumeSent = (pauseAt < 0);
	while (!ep.GetStats().cleared) {
		const PInt64 elapsed = (PTime() - start).GetMilliSeconds();
		if (elapsed >= holdMs)
			break;
		PThread::Sleep(50);
		ep.Poll();
		ep.UpdateRTPStats();
		const bool sendInput = !inputSent && elapsed >= 1000;
		const bool sendPause = !pauseSent && elapsed >= pauseAt;
		const bool sendResume = pauseSent && !resumeSent && elapsed >= pauseAt + 2000;
		if (!sendInput && !sendPause && !sendResume)
			continue;
		H323Connection * connection = ep.FindConnectionWithLock(ep.GetToken());
		if (connection == NULL)
			continue;
		if (sendInput) {
			const PCaselessString mode = args.GetOptionString("user-input-mode", "string");
			connection->SetSendUserInputMode(mode == "q931" ? H323Connection::SendUserInputAsQ931
				: mode == "tone" ? H323Connection::SendUserInputAsTone : H323Connection::SendUserInputAsString);
			connection->SendUserInput(args.GetOptionString("user-input"));
			inputSent = true;
		}
		if (sendPause) {
			PTRACE(1, "GKTESTEP\tSending an empty capability set");
			ep.MarkPause(false);
			connection->SendCapabilitySet(true);
			pauseSent = true;
		}
		if (sendResume) {
			PTRACE(1, "GKTESTEP\tSending the full capability set again");
			ep.MarkPause(true);
			connection->SendCapabilitySet(false);
			resumeSent = true;
		}
		connection->Unlock();
	}
}

static bool HexToBytes(const PString & hex, PBYTEArray & bytes)
{
	if (hex.GetLength() != 32)
		return false;
	bytes.SetSize(16);
	for (PINDEX i = 0; i < 16; ++i)
		bytes[i] = (BYTE)hex.Mid(2 * i, 2).AsUnsigned(16);
	return true;
}

// the assignedGatekeeper and alternateGatekeeper RAS addresses in a GCF or RCF
template<class RAS> static void GetAssignedGKs(const RAS & confirm, PString & assignedGK, PStringArray & alternateGKs)
{
	if (confirm.HasOptionalField(RAS::e_assignedGatekeeper))
		assignedGK = H323TransportAddress(confirm.m_assignedGatekeeper.m_rasAddress);
	if (confirm.HasOptionalField(RAS::e_alternateGatekeeper)) {
		for (PINDEX i = 0; i < confirm.m_alternateGatekeeper.GetSize(); ++i)
			alternateGKs.AppendString(H323TransportAddress(confirm.m_alternateGatekeeper[i].m_rasAddress));
	}
}

// --spoof: send a single RAS message with somebody else's endpoint identifier and write the gatekeeper's
// answer as JSON: {"sent": "URQ", "reply": "unregistrationReject", "rejectReason": "notCurrentlyRegistered"},
// reply is "none" if nothing came back within 2 seconds
// --spoof LCF: answer LRQs the gatekeeper sent to one of its neighbors: an LCF for each requestSeqNum in
// --spoof-seq (GnuGk counts them up from 1), pointing the call to --spoof-target, with the nonStandardData of
// --spoof-nonstd (neighbor:<id> GnuGk neighbor ID, cisco: Cisco's H.221 code, none); no reply is expected
static void SendSpoofedRAS(PArgList & args)
{
	const PCaselessString kind = args.GetOptionString("spoof");
	const PString epid = args.GetOptionString("spoof-epid");
	PBYTEArray callID, confID;
	HexToBytes(args.GetOptionString("spoof-callid"), callID);
	HexToBytes(args.GetOptionString("spoof-confid"), confID);

	PString listen = args.GetOptionString("listen", "*");
	PIPSocket::Address localIP(listen.Left(listen.Find(':')));
	const WORD localPort = (WORD)args.GetOptionString("ras-port", "0").AsUnsigned();
	PString gk = args.GetOptionString("gk");
	PIPSocket::Address gkIP(gk.Left(gk.Find(':')));
	const WORD gkPort = gk.Find(':') != P_MAX_INDEX ? (WORD)gk.Mid(gk.Find(':') + 1).AsUnsigned() : 1719;
	const PStringArray aliases = args.GetOptionString("alias", "spoofer").Tokenise(",", false);

	PASN_Object::SetMaximumArraySize(100000);	// --spoof-count may ask for more aliases than PTLib's default allows
	H225_RasMessage ras;
	const unsigned seqNum = 4711;
	if (kind == "URQ") {
		ras.SetTag(H225_RasMessage::e_unregistrationRequest);
		H225_UnregistrationRequest & urq = ras;
		urq.m_requestSeqNum = seqNum;
		urq.m_callSignalAddress.SetSize(1);
		H323TransportAddress(localIP, 1720).SetPDU(urq.m_callSignalAddress[0]);
		urq.IncludeOptionalField(H225_UnregistrationRequest::e_endpointIdentifier);
		urq.m_endpointIdentifier = epid;
		if (args.HasOption("alias")) {
			urq.IncludeOptionalField(H225_UnregistrationRequest::e_endpointAlias);
			H323SetAliasAddresses(aliases, urq.m_endpointAlias);
		}
	} else if (kind == "DRQ") {
		ras.SetTag(H225_RasMessage::e_disengageRequest);
		H225_DisengageRequest & drq = ras;
		drq.m_requestSeqNum = seqNum;
		drq.m_endpointIdentifier = epid;
		drq.m_conferenceID.SetValue(confID);
		drq.m_callReferenceValue = 1;
		drq.m_disengageReason.SetTag(H225_DisengageReason::e_normalDrop);
		drq.IncludeOptionalField(H225_DisengageRequest::e_callIdentifier);
		drq.m_callIdentifier.m_guid.SetValue(callID);
		drq.IncludeOptionalField(H225_DisengageRequest::e_answeredCall);
		drq.m_answeredCall = false;
	} else if (kind == "BRQ") {
		ras.SetTag(H225_RasMessage::e_bandwidthRequest);
		H225_BandwidthRequest & brq = ras;
		brq.m_requestSeqNum = seqNum;
		brq.m_endpointIdentifier = epid;
		brq.m_conferenceID.SetValue(confID);
		brq.m_callReferenceValue = 1;
		brq.m_bandWidth = 1;
		brq.IncludeOptionalField(H225_BandwidthRequest::e_callIdentifier);
		brq.m_callIdentifier.m_guid.SetValue(callID);
	} else if (kind == "ARQ") {
		ras.SetTag(H225_RasMessage::e_admissionRequest);
		H225_AdmissionRequest & arq = ras;
		arq.m_requestSeqNum = seqNum;
		arq.m_callType.SetTag(H225_CallType::e_pointToPoint);
		arq.m_endpointIdentifier = epid;
		arq.IncludeOptionalField(H225_AdmissionRequest::e_destinationInfo);
		H323SetAliasAddresses(aliases, arq.m_destinationInfo);
		arq.m_srcInfo.SetSize(1);
		H323SetAliasAddress(PString("spoofer"), arq.m_srcInfo[0]);
		arq.m_bandWidth = 1280;
		arq.m_callReferenceValue = 1;
		arq.m_conferenceID = OpalGloballyUniqueID();
		arq.m_activeMC = false;
		arq.m_answerCall = false;
		arq.IncludeOptionalField(H225_AdmissionRequest::e_callIdentifier);
		arq.m_callIdentifier.m_guid = OpalGloballyUniqueID();
	} else if (kind == "GRQ") {
		ras.SetTag(H225_RasMessage::e_gatekeeperRequest);
		H225_GatekeeperRequest & grq = ras;
		grq.m_requestSeqNum = seqNum;
		grq.m_protocolIdentifier.SetValue("0.0.8.2250.0.7");
		H323TransportAddress(localIP, localPort).SetPDU(grq.m_rasAddress);
		grq.m_endpointType.IncludeOptionalField(H225_EndpointType::e_terminal);
		grq.IncludeOptionalField(H225_GatekeeperRequest::e_endpointAlias);
		H323SetAliasAddresses(aliases, grq.m_endpointAlias);
		grq.IncludeOptionalField(H225_GatekeeperRequest::e_supportsAssignedGK);
		grq.m_supportsAssignedGK = true;
	} else if (kind == "RRQ") {
		// a registration with --spoof-count aliases (default 1), to test array size limits
		ras.SetTag(H225_RasMessage::e_registrationRequest);
		H225_RegistrationRequest & rrq = ras;
		rrq.m_requestSeqNum = seqNum;
		rrq.m_protocolIdentifier.SetValue("0.0.8.2250.0.7");
		rrq.m_discoveryComplete = false;
		rrq.m_callSignalAddress.SetSize(1);
		H323TransportAddress(localIP, 1720).SetPDU(rrq.m_callSignalAddress[0]);
		rrq.m_rasAddress.SetSize(1);
		H323TransportAddress(localIP, localPort).SetPDU(rrq.m_rasAddress[0]);
		if (args.HasOption("spoof-sigaddr")) {	// a list of signaling addresses instead of our own
			const PStringArray addrs = args.GetOptionString("spoof-sigaddr").Tokenise(",", false);
			rrq.m_callSignalAddress.SetSize(addrs.GetSize());
			for (PINDEX i = 0; i < addrs.GetSize(); ++i) {
				const PINDEX colon = addrs[i].Find(':');
				H323TransportAddress(PIPSocket::Address(addrs[i].Left(colon)), (WORD)addrs[i].Mid(colon + 1).AsUnsigned())
					.SetPDU(rrq.m_callSignalAddress[i]);
			}
		}
		if (args.HasOption("spoof-rasaddr")) {
			const PString addr = args.GetOptionString("spoof-rasaddr");
			H323TransportAddress(PIPSocket::Address(addr.Left(addr.Find(':'))), (WORD)addr.Mid(addr.Find(':') + 1).AsUnsigned())
				.SetPDU(rrq.m_rasAddress[0]);
		}
		rrq.m_terminalType.IncludeOptionalField(H225_EndpointType::e_terminal);
		rrq.m_endpointVendor.m_vendor.m_t35CountryCode = 9;
		const unsigned count = args.GetOptionString("spoof-count", "1").AsUnsigned();
		PStringArray names;
		for (unsigned i = 0; i < count; ++i)
			names.AppendString(aliases[0] + (i ? PString(i) : PString::Empty()));
		rrq.IncludeOptionalField(H225_RegistrationRequest::e_terminalAlias);
		H323SetAliasAddresses(names, rrq.m_terminalAlias);
		rrq.m_keepAlive = false;
		if (args.HasOption("spoof-assignedgk")) {	// tell the gatekeeper which assigned gatekeeper we have
			const PString addr = args.GetOptionString("spoof-assignedgk");
			rrq.IncludeOptionalField(H225_RegistrationRequest::e_assignedGatekeeper);
			H323TransportAddress(PIPSocket::Address(addr.Left(addr.Find(':'))), (WORD)addr.Mid(addr.Find(':') + 1).AsUnsigned())
				.SetPDU(rrq.m_assignedGatekeeper.m_rasAddress);
		}
		if (!epid.IsEmpty()) {	// additive registration for this endpoint in a lightweight RRQ
			rrq.IncludeOptionalField(H225_RegistrationRequest::e_endpointIdentifier);
			rrq.m_endpointIdentifier = epid;
			rrq.IncludeOptionalField(H225_RegistrationRequest::e_keepAlive);
			rrq.m_keepAlive = true;
			rrq.IncludeOptionalField(H225_RegistrationRequest::e_additiveRegistration);
		}
	} else if (kind == "IRR") {
		ras.SetTag(H225_RasMessage::e_infoRequestResponse);
		H225_InfoRequestResponse & irr = ras;
		irr.m_requestSeqNum = seqNum;
		irr.m_endpointIdentifier = epid;
		H323TransportAddress(localIP, localPort).SetPDU(irr.m_rasAddress);
		irr.m_callSignalAddress.SetSize(1);
		H323TransportAddress(localIP, 1720).SetPDU(irr.m_callSignalAddress[0]);
		irr.IncludeOptionalField(H225_InfoRequestResponse::e_needResponse);
		irr.m_needResponse = true;
	} else if (kind == "LCF") {
		ras.SetTag(H225_RasMessage::e_locationConfirm);
		H225_LocationConfirm & lcf = ras;
		lcf.m_requestSeqNum = 1;	// set for each message below
		PString target = args.GetOptionString("spoof-target", localIP.AsString() + ":1720");
		PIPSocket::Address targetIP(target.Left(target.Find(':')));
		const WORD targetPort = target.Find(':') != P_MAX_INDEX ? (WORD)target.Mid(target.Find(':') + 1).AsUnsigned() : 1720;
		H323TransportAddress(targetIP, targetPort).SetPDU(lcf.m_callSignalAddress);
		H323TransportAddress(localIP, localPort).SetPDU(lcf.m_rasAddress);
		lcf.IncludeOptionalField(H225_LocationConfirm::e_destinationInfo);
		H323SetAliasAddresses(aliases, lcf.m_destinationInfo);
		const PString nonstd = args.GetOptionString("spoof-nonstd", "none");
		if (nonstd.Left(9) == "neighbor:") {
			// what GnuGk puts into its LRQs to a GnuGk neighbor: H.221 Poland / GnuGk / neighbor ID, the neighbor's name
			lcf.IncludeOptionalField(H225_LocationConfirm::e_nonStandardData);
			lcf.m_nonStandardData.m_nonStandardIdentifier.SetTag(H225_NonStandardIdentifier::e_h221NonStandard);
			H225_H221NonStandard & t35 = lcf.m_nonStandardData.m_nonStandardIdentifier;
			t35.m_t35CountryCode = 138;
			t35.m_manufacturerCode = 2;
			t35.m_t35Extension = 1;
			lcf.m_nonStandardData.m_data.SetValue(nonstd.Mid(9));
		} else if (nonstd == "cisco") {
			// Cisco's H.221 code with empty data
			lcf.IncludeOptionalField(H225_LocationConfirm::e_nonStandardData);
			lcf.m_nonStandardData.m_nonStandardIdentifier.SetTag(H225_NonStandardIdentifier::e_h221NonStandard);
			H225_H221NonStandard & t35 = lcf.m_nonStandardData.m_nonStandardIdentifier;
			t35.m_t35CountryCode = 181;
			t35.m_manufacturerCode = 18;
			t35.m_t35Extension = 0;
		} else if (nonstd != "none") {
			cerr << "--spoof-nonstd must be neighbor:<id>, cisco or none" << endl;
			PProcess::Current().SetTerminationValue(2);
			return;
		}
	} else {
		cerr << "--spoof must be URQ, DRQ, BRQ, ARQ, GRQ, RRQ, IRR or LCF" << endl;
		PProcess::Current().SetTerminationValue(2);
		return;
	}

	PString reply = "none", reason, assignedGK;
	PStringArray alternateGKs;
	PUDPSocket socket;
	if (!socket.Listen(localIP, 1, localPort)) {
		cerr << "Can't open UDP port " << localPort << " on " << localIP << endl;
		PProcess::Current().SetTerminationValue(2);
		return;
	}
	socket.SetSendAddress(gkIP, gkPort);
	if (kind == "LCF") {
		// one LCF per sequence number, nothing comes back
		PString seqs = args.GetOptionString("spoof-seq", "1-200");
		const unsigned first = seqs.Left(seqs.Find('-')).AsUnsigned();
		const unsigned last = seqs.Find('-') != P_MAX_INDEX ? seqs.Mid(seqs.Find('-') + 1).AsUnsigned() : first;
		H225_LocationConfirm & lcf = ras;
		for (unsigned n = first; n <= last; ++n) {
			lcf.m_requestSeqNum = n;
			if (n == first)
				PTRACE(1, "GKTESTEP\tSending spoofed LCFs " << seqs << ", the first one\n" << setprecision(2) << ras);
			PPER_Stream out;
			ras.Encode(out);
			out.CompleteEncoding();
			socket.Write(out.GetPointer(), out.GetSize());
		}
		socket.SetReadTimeout(0);
	} else {
		PPER_Stream out;
		ras.Encode(out);
		out.CompleteEncoding();
		PTRACE(1, "GKTESTEP\tSending spoofed RAS message\n" << setprecision(2) << ras);
		if (args.HasOption("spoof-dump")) {	// also write the encoded message (eg. as a fuzzing seed)
			PFile dump(args.GetOptionString("spoof-dump"), PFile::WriteOnly);
			dump.Write(out.GetPointer(), out.GetSize());
		}
		socket.Write(out.GetPointer(), out.GetSize());
		socket.SetReadTimeout(2000);
	}
	BYTE buffer[4096];
	while (socket.Read(buffer, sizeof(buffer))) {
		PPER_Stream in(buffer, socket.GetLastReadCount());
		H225_RasMessage answer;
		if (!answer.Decode(in))
			continue;
		PTRACE(1, "GKTESTEP\tReceived\n" << setprecision(2) << answer);
		if (answer.GetTag() == H225_RasMessage::e_requestInProgress)
			continue;
		reply = answer.GetTagName();
		switch (answer.GetTag()) {
			case H225_RasMessage::e_gatekeeperConfirm:
				GetAssignedGKs((const H225_GatekeeperConfirm &)answer, assignedGK, alternateGKs);
				break;
			case H225_RasMessage::e_registrationConfirm:
				GetAssignedGKs((const H225_RegistrationConfirm &)answer, assignedGK, alternateGKs);
				break;
			case H225_RasMessage::e_unregistrationReject:
				reason = ((const H225_UnregistrationReject &)answer).m_rejectReason.GetTagName();
				break;
			case H225_RasMessage::e_disengageReject:
				reason = ((const H225_DisengageReject &)answer).m_rejectReason.GetTagName();
				break;
			case H225_RasMessage::e_bandwidthReject:
				reason = ((const H225_BandwidthReject &)answer).m_rejectReason.GetTagName();
				break;
			case H225_RasMessage::e_admissionReject:
				reason = ((const H225_AdmissionReject &)answer).m_rejectReason.GetTagName();
				break;
			case H225_RasMessage::e_registrationReject:
				reason = ((const H225_RegistrationReject &)answer).m_rejectReason.GetTagName();
				break;
			default:
				break;
		}
		break;
	}

	PTextFile out_file;
	if (!out_file.Open(args.GetOptionString("result"), PFile::WriteOnly)) {
		cerr << "Can't write " << args.GetOptionString("result") << endl;
		PProcess::Current().SetTerminationValue(2);
		return;
	}
	out_file << "{\"sent\": " << JSONString(kind.ToUpper()) << ", \"reply\": " << JSONString(reply)
		<< ", \"rejectReason\": " << JSONString(reason) << ", \"assignedGK\": " << JSONString(assignedGK)
		<< ", \"alternateGKs\": [";
	for (PINDEX i = 0; i < alternateGKs.GetSize(); ++i)
		out_file << (i ? ", " : "") << JSONString(alternateGKs[i]);
	out_file << "]}\n";
	out_file.Close();
}

#ifdef H323_TLS
// TLS for the call signaling with exactly one TLS version (--tls-version)
static bool SetupTLS(H323EndPoint & ep, const PArgList & args, const PIPSocket::Address & listenAddr)
{
	const PString version = args.GetOptionString("tls-version");
	int protocol = 0;
	if (version == "1.1")
		protocol = TLS1_1_VERSION;
	else if (version == "1.2")
		protocol = TLS1_2_VERSION;
	else if (version == "1.3")
		protocol = TLS1_3_VERSION;
	else {
		cerr << "--tls-version must be 1.1, 1.2 or 1.3" << endl;
		return false;
	}
	if (!ep.TLS_SetCAFile(args.GetOptionString("tls-ca"))
		|| !ep.TLS_SetCertificate(args.GetOptionString("tls-cert"))
		|| !ep.TLS_SetPrivateKey(args.GetOptionString("tls-key"), PString::Empty())) {
		cerr << "Can't load the TLS certificates" << endl;
		return false;
	}
	// OpenSSL 3 only does TLS 1.1 at security level 0
	if (protocol == TLS1_1_VERSION && !ep.TLS_SetCipherList("ALL:!ADH:!LOW:!EXP:!MD5:!RC4:@STRENGTH:@SECLEVEL=0")) {
		cerr << "Can't set the TLS cipher list" << endl;
		return false;
	}
	SSL_CTX * context = *ep.GetTransportContext();
	// the minimum first: the system's OpenSSL config may have set a higher one
	if (SSL_CTX_set_min_proto_version(context, protocol) != 1 || SSL_CTX_set_max_proto_version(context, protocol) != 1) {
		cerr << "OpenSSL doesn't support TLS " << version << endl;
		return false;
	}
	return ep.TLS_Initialise(listenAddr);
}
#endif

void GkTestEp::Main()
{
	PArgList & args = GetArguments();
	args.Parse(
		"-gk:"
		"-alias:"
		"-listen:"
		"-password:"
		"-h46018."
		"-h46019m."
		"-t120."
		"-t120-address:"
		"-t120-ack."
		"-t120-encrypted."
		"-t120-connect."
		"-h245-address:"
		"-h46017."
		"-h46026."
		"-h235-media."
		"-tls-version:"
		"-tls-ca:"
		"-tls-cert:"
		"-tls-key:"
		"-user-input:"
		"-user-input-mode:"
		"-pause-after:"
		"-spoof:"
		"-spoof-epid:"
		"-spoof-callid:"
		"-spoof-confid:"
		"-spoof-count:"
		"-spoof-dump:"
		"-spoof-seq:"
		"-spoof-nonstd:"
		"-spoof-target:"
		"-spoof-sigaddr:"
		"-spoof-rasaddr:"
		"-spoof-assignedgk:"
		"-no-faststart."
		"-h2351."
		"-full-q931."
		"-md5-unsigned:"
		"-q931-unsigned:"
		"-q931-wrong-hash:"
		"-call-id:"
		"-nat-instruct:"
		"-answer-own-call:"
		"-answer-2nd-connection."
		"-reject:"
		"-hangup-after:"
		"-answer-delay:"
		"-calls:"
		"-add-alias:"
		"-gateway."
		"-no-tunneling."
		"-no-gk."
		"-ras-port:"
		"-rtp-ports:"
		"-bandwidth:"
		"-brq:"
		"-call:"
		"-duration:"
		"-timeout:"
		"-result:"
		"-trace:"
		"-log:"
		"h-help.", false);

	if (!args.HasOption('h') && args.HasOption("spoof") && args.HasOption("gk") && args.HasOption("result")) {
		SendSpoofedRAS(args);
		return;
	}

	if (args.HasOption('h') || !(args.HasOption("gk") || args.HasOption("no-gk")) || !args.HasOption("alias") || !args.HasOption("result")) {
		cout << "usage: gktestep --gk ip[:port]|--no-gk --alias name[,name...] --result file.json [options]\n"
			"  --no-gk              don't use a gatekeeper (calls go to the address given with --call)\n"
			"  --ras-port port      local RAS port (default 1719)\n"
			"  --rtp-ports min-max  local RTP/RTCP port range\n"
			"  --bandwidth n        bandwidth to ask for in ARQs (units of 100 bit/s)\n"
			"  --brq n              caller: send a BRQ for this bandwidth 1 second into the call\n"
			"  --listen ip[:port]   signaling listener (default *:1720), [ipv6]:port for IPv6\n"
			"  --password pw        register with H.235 MD5 tokens\n"
			"  --h2351              use H.235.1 (Procedure I) tokens instead of MD5, also in the call Setup\n"
			"  --full-q931          with --h2351: put tokens into all Q.931 messages, not only the Setup\n"
			"  --q931-unsigned list    with --h2351: send these Q.931 messages without token (Setup,Connect)\n"
			"  --q931-wrong-hash list  with --h2351: sign these Q.931 messages with a wrong password (Setup,Connect)\n"
			"  --call-id id         caller: use this call identifier (32 hex digits) in the Setup\n"
			"  --nat-instruct n     caller: put a H.460.24 NATInstruct into the Setup (7 = Annex A, 8 = Annex B)\n"
			"  --answer-own-call msg  hostile caller: when the callee rings, send this message (CallProceeding, Alerting\n"
			"                       or Connect) for our own call, with a feature set that names H.460.26\n"
			"  --answer-2nd-connection  with --answer-own-call: first pick up the own call with a H.460.18 Facility on\n"
			"                       a 2nd connection and send the message there\n"
			"  --md5-unsigned list  send these RAS messages without MD5 token (RRQ,URQ,ARQ,BRQ,DRQ,IRR)\n"
			"  --h46018             use H.460.18/.19 NAT traversal\n"
			"  --h46019m            with --h46018: use H.460.19 RTP multiplexing (receive and send)\n"
			"  --t120               offer T.120 in the capability set and open a T.120 channel when the call is up\n"
			"  --t120-ack           accept a T.120 channel we receive with our own OpenLogicalChannelAck\n"
			"  --t120-encrypted     open the T.120 channel as encrypted channel (dataType h235Media)\n"
			"  --t120-address ip:port  separate stack address in our T.120 OLC or OLCAck (default: signaling IP:1503)\n"
			"  --t120-connect       connect to the separate stack address in a T.120 OLC we receive or in the OLCAck\n"
			"                       for our T.120 channel, send \"version\", report t120Connected and the answer as t120Reply\n"
			"  --h245-address ip:port  callee: announce this H.245 address in the CallProceeding\n"
			"  --h46017             register and signal over one TCP connection to the gatekeeper (H.460.17)\n"
			"  --h46026             with --h46017: send the media over that TCP connection too (H.460.26)\n"
			"  --h235-media         offer H.235.6 media encryption (AES 128)\n"
			"  --tls-version v      TLS with exactly this version (1.1, 1.2 or 1.3) and the PEM files --tls-ca, --tls-cert\n"
			"                       and --tls-key: listen on port 1300, with --h46017 also for the connection to the gatekeeper\n"
			"  --user-input text    send this user input 1 second into the call\n"
			"  --user-input-mode m  how to send it: string (H.245 alphanumeric, default), tone (H.245 signal)\n"
			"                       or q931 (keypad IE in a Q.931 Information)\n"
			"  --pause-after sec    send an empty capability set this long into the call (the other side closes\n"
			"                       its channels), and the full one again 2 seconds later\n"
			"  --spoof msg          no endpoint: send one RAS message (URQ, DRQ, BRQ, ARQ, GRQ, RRQ or IRR) to the gatekeeper\n"
			"                       with the endpoint ID of --spoof-epid and report the reply; --spoof-callid and\n"
			"                       --spoof-confid (32 hex digits) name the call, --spoof-count: aliases in an RRQ,\n"
			"                       --spoof-dump file: also write the encoded message to file\n"
			"                       LCF: answer the gatekeeper's LRQs to a neighbor, one LCF per --spoof-seq n-m (default\n"
			"                       1-200) pointing to --spoof-target ip:port, --spoof-nonstd neighbor:<id>|cisco|none\n"
			"  --no-faststart       open media with H.245 only\n"
			"  --no-tunneling       use a separate H.245 channel instead of H.245 tunneling\n"
			"  --call alias         call this alias, otherwise answer one call\n"
			"  --calls n            caller: make n calls one after the other, callee: answer up to n calls\n"
			"  --add-alias a[,b]    add these aliases with an additive registration (sent with the next keep-alive RRQ)\n"
			"  --gateway            register as gateway (prefixes come from the gatekeeper config)\n"
			"  --reject busy|denied refuse incoming calls as busy (cause 17) or rejected (cause 21)\n"
			"  --hangup-after sec   callee: hang up an answered call after this time\n"
			"  --answer-delay sec   callee: ring this long before answering\n"
			"  --duration sec       how long to keep the call up (caller) or to wait for a call (callee)\n"
			"  --timeout sec        max. time for registration and call setup (default 10)\n"
			"  --trace n --log file PTLib trace output\n";
		SetTerminationValue(2);
		return;
	}

	if (args.HasOption("trace"))
		PTrace::Initialise(args.GetOptionString("trace").AsInteger(),
			args.HasOption("log") ? (const char *)args.GetOptionString("log") : NULL,
			PTrace::Timestamp | PTrace::Thread | PTrace::FileAndLine);

	const unsigned timeoutMs = args.GetOptionString("timeout", "10").AsUnsigned() * 1000;
	const unsigned durationMs = args.GetOptionString("duration", "5").AsUnsigned() * 1000;
	// a comma separated list: the first one is the local user name, numbers become dialedDigits aliases
	const PStringArray aliases = args.GetOptionString("alias").Tokenise(",", false);
	const PString alias = aliases[0];

	TestEndPoint * ep = new TestEndPoint;
	ep->SetLocalUserName(alias);
	for (PINDEX i = 1; i < aliases.GetSize(); ++i)
		ep->AddAliasName(aliases[i]);
	if (args.HasOption("reject")) {
		PString reject = args.GetOptionString("reject");
		if (reject != "busy" && reject != "denied") {
			cerr << "--reject must be busy or denied" << endl;
			SetTerminationValue(2);
			return;
		}
		ep->SetReject(reject);
	}
	ep->SetAnswerDelay(args.GetOptionString("answer-delay", "0").AsUnsigned() * 1000);
	if (args.HasOption("gateway"))
		ep->SetTerminalType(H323EndPoint::e_GatewayOnly);
	if (args.HasOption("bandwidth"))
		ep->SetInitialBandwidth(args.GetOptionString("bandwidth").AsUnsigned());
#ifdef H323_H235
	if (args.HasOption("h235-media")) {
		ep->UseMediaEncryption(true);
		ep->SetH235MediaEncryption(H323EndPoint::encyptRequest, H323EndPoint::encypt128, 1024);
		ep->EncryptionCacheInitialise();	// make the Diffie-Hellman keys now, not during the call setup
	}
#else
	if (args.HasOption("h235-media")) {
		cerr << "H323Plus was built without H.235 media encryption" << endl;
		SetTerminationValue(2);
		return;
	}
#endif
	if (args.HasOption("pause-after")) {
		// no jitter buffer: when the receive channel is opened a second time, the jitter buffer thread of the
		// first one makes PTLib's housekeeping thread crash at the end of the call
		ep->SetAudioJitterDelay(0, 0);
	}
	t120Offer = args.HasOption("t120");
	t120Address = args.GetOptionString("t120-address");
	t120Ack = args.HasOption("t120-ack");
	t120Encrypted = args.HasOption("t120-encrypted");
	t120Connect = args.HasOption("t120-connect");
	announcedH245Address = args.GetOptionString("h245-address");
	if (args.HasOption("call-id") && !HexToBytes(args.GetOptionString("call-id"), forcedCallID)) {
		cerr << "--call-id must be 32 hex digits" << endl;
		SetTerminationValue(2);
		return;
	}
	if (args.HasOption("nat-instruct"))
		natInstruct = args.GetOptionString("nat-instruct").AsInteger();
	answerOwnCall = args.GetOptionString("answer-own-call");
	answerFrom2ndConnection = args.HasOption("answer-2nd-connection");
	ep->DisableFastStart(args.HasOption("no-faststart"));
	ep->DisableH245Tunneling(args.HasOption("no-tunneling"));
	ep->SetSilenceDetectionMode(H323AudioCodec::NoSilenceDetection);

	// G.711 only, it's built into H323Plus and needs no plugins
	ep->SetCapability(0, 0, new H323_G711Capability(H323_G711Capability::muLaw));
	ep->SetCapability(0, 0, new H323_G711Capability(H323_G711Capability::ALaw));
	ep->AddAllUserInputCapabilities(0, P_MAX_INDEX);

	if (args.HasOption("h46026") && !args.HasOption("h46017")) {
		cerr << "--h46026 needs --h46017 (H.460.26 tunnels the media over the H.460.17 connection)" << endl;
		SetTerminationValue(2);
		return;
	}
#ifdef H323_H460
	// TLS: H.460.22 tells the gatekeeper that we support it
	if (args.HasOption("h46018") || args.HasOption("h46017") || args.HasOption("tls-version")) {
		ep->H46018Enable(args.HasOption("h46018"));
#ifdef H323_H46019M
		ep->H46019MEnable(args.HasOption("h46019m"));
		ep->H46019MSending(args.HasOption("h46019m"));
#else
		if (args.HasOption("h46019m")) {
			cerr << "H323Plus was built without H.460.19 multiplexing" << endl;
			SetTerminationValue(2);
			return;
		}
#endif
#ifdef H323_H46023
		ep->H46023Enable(false);
#endif
#ifdef H323_H46026
		ep->H46026Enable(args.HasOption("h46026"));
#else
		if (args.HasOption("h46026")) {
			cerr << "H323Plus was built without H.460.26" << endl;
			SetTerminationValue(2);
			return;
		}
#endif
		// the application has to load the base feature set, otherwise the H.460 features of a call have no
		// endpoint (H.460.19 isn't offered in the Setup, H323Plus crashes on a multiplexing Connect)
		ep->LoadBaseFeatureSet();
	} else {
		ep->FeatureSetDisable();	// no H.460 features at all
	}
#else
	if (args.HasOption("h46018") || args.HasOption("h46017")) {
		cerr << "H323Plus was built without H.460 support" << endl;
		SetTerminationValue(2);
		return;
	}
#endif

	if (args.HasOption("rtp-ports")) {
		PStringArray range = args.GetOptionString("rtp-ports").Tokenise("-", false);
		if (range.GetSize() == 2)
			ep->SetRtpIpPorts(range[0].AsUnsigned(), range[1].AsUnsigned());
	}

	// ip:port, or [ipv6]:port
	PString listen = args.GetOptionString("listen", "*:1720");
	PString listenIP;
	WORD listenPort = 1720;
	const bool ipv6 = (listen.Left(1) == "[");
	if (ipv6) {
		listenIP = listen(1, listen.Find(']') - 1);
		if (listen.Find("]:") != P_MAX_INDEX)
			listenPort = (WORD)listen.Mid(listen.Find("]:") + 2).AsUnsigned();
		PIPSocket::SetDefaultIpAddressFamilyV6();
	} else {
		listenIP = listen.Left(listen.Find(':'));
		if (listen.Find(':') != P_MAX_INDEX)
			listenPort = (WORD)listen.Mid(listen.Find(':') + 1).AsUnsigned();
	}
	PIPSocket::Address listenAddr = (listenIP == "*" || listenIP.IsEmpty()) ? PIPSocket::Address::GetAny(4) : PIPSocket::Address(listenIP);
	if (!ep->StartListener(new H323ListenerTCP(*ep, listenAddr, listenPort))) {
		cerr << "Could not start listener on " << listen << endl;
		SetTerminationValue(2);
		return;
	}
	if (args.HasOption("tls-version")) {
#ifdef H323_TLS
		if (!SetupTLS(*ep, args, listenAddr)) {
			SetTerminationValue(2);
			return;
		}
#else
		cerr << "H323Plus was built without TLS" << endl;
		SetTerminationValue(2);
		return;
#endif
	}

	if (args.HasOption("password")) {
		if (args.HasOption("h2351")) {
#ifdef H323_SSL
			std::set<unsigned> unsignedQ931, wrongHashQ931;
			if (!Q931Tags(args.GetOptionString("q931-unsigned"), unsignedQ931)
				|| !Q931Tags(args.GetOptionString("q931-wrong-hash"), wrongHashQ931)) {
				SetTerminationValue(2);
				return;
			}
			ep->SetBadQ931(unsignedQ931, wrongHashQ931);
			ep->UseTokens(TestEndPoint::H2351Tokens, args.HasOption("full-q931"));
			ep->SetEPPassword(args.GetOptionString("password"));	// for the call signaling
#else
			cerr << "H323Plus was built without SSL, no H.235.1 support" << endl;
			SetTerminationValue(2);
			return;
#endif
		} else {
			ep->UseTokens(TestEndPoint::MD5Tokens, false);
			PStringArray names = args.GetOptionString("md5-unsigned").Tokenise(",", false);
			std::set<unsigned> unsignedRAS;
			for (PINDEX i = 0; i < names.GetSize(); ++i) {
				unsigned tag;
				if (!RASTag(names[i].Trim(), tag)) {
					cerr << "Unknown RAS message " << names[i] << endl;
					SetTerminationValue(2);
					return;
				}
				unsignedRAS.insert(tag);
			}
			ep->SetUnsignedRAS(unsignedRAS);
		}
		ep->SetGatekeeperPassword(args.GetOptionString("password"));
	}

	const bool noGk = args.HasOption("no-gk");
	bool registered = false;
	if (!noGk) {
		PString gk = args.GetOptionString("gk");
		PString localRAS = (listenIP == "*" || listenIP.IsEmpty()) ? PString::Empty() : (ipv6 ? "[" + listenIP + "]" : listenIP);
		if (!localRAS.IsEmpty() && args.HasOption("ras-port"))
			localRAS += ":" + args.GetOptionString("ras-port");
		if (args.HasOption("h46017")) {
#ifdef H323_H46017
			// RAS is tunneled over a TCP connection to the gatekeeper's signaling port, or a TLS connection to its TLS port
			registered = ep->H46017CreateConnection(gk.Find(':') != P_MAX_INDEX || ipv6 ? gk : gk + (args.HasOption("tls-version") ? ":1300" : ":1720"), false);
#else
			cerr << "H323Plus was built without H.460.17" << endl;
			SetTerminationValue(2);
			return;
#endif
		} else {
			ep->UseGatekeeper(gk, PString::Empty(), localRAS);	// the result is reported by the RCF/RRJ callbacks
			registered = WaitFor(Registered, *ep, timeoutMs) && ep->IsConfirmed();
		}
	}

	TestGatekeeper * testGk = dynamic_cast<TestGatekeeper *>(ep->GetGatekeeper());
	if (registered && args.HasOption("add-alias") && testGk != NULL)
		testGk->AddAliasesOnNextRRQ(args.GetOptionString("add-alias").Tokenise(",", false));

	bool callAttempted = false;
	int brqResult = -1;	// -1: no BRQ sent, 0: BRJ, 1: BCF
	if (registered || noGk) {
		const unsigned calls = args.GetOptionString("calls", "1").AsUnsigned();
		if (args.HasOption("call")) {
			callAttempted = true;
			for (unsigned i = 0; i < calls; ++i) {
				if (i > 0)
					PThread::Sleep(200);
				PString token;
				ep->MakeCall(args.GetOptionString("call"), token);
				if (WaitFor(Connected, *ep, timeoutMs) && ep->GetStats().connected) {
					if (args.HasOption("brq") && !WaitFor(Cleared, *ep, 1000)) {
						H323Connection * connection = ep->FindConnectionWithLock(ep->GetToken());
						if (connection != NULL) {
							brqResult = ep->GetGatekeeper()->BandwidthRequest(*connection, args.GetOptionString("brq").AsUnsigned()) ? 1 : 0;
							connection->Unlock();
						}
					}
					HoldCall(*ep, args, durationMs);	// keep the call up (unless the other side hangs up)
					ep->UpdateRTPStats();
					ep->ClearCall(ep->GetToken());
				} else if (!ep->GetStats().cleared) {
					PTRACE(1, "GKTESTEP\tNot answered within the timeout, hanging up");
					ep->ClearCall(token);
				}
				WaitFor(Cleared, *ep, timeoutMs);
				ep->FinishCall();
			}
		} else {
			// wait for calls (up to --calls) and stay until they end or the time is up
			const PTime deadline = PTime() + PTimeInterval(durationMs);
			for (unsigned i = 0; i < calls; ++i) {
				PInt64 remaining = (deadline - PTime()).GetMilliSeconds();
				if (remaining <= 0 || !WaitFor(Connected, *ep, (unsigned)remaining))
					break;
				callAttempted = true;
				if (ep->GetStats().connected) {
					if (args.HasOption("hangup-after")) {
						HoldCall(*ep, args, args.GetOptionString("hangup-after").AsUnsigned() * 1000);
						ep->UpdateRTPStats();
						ep->ClearCall(ep->GetToken());
						WaitFor(Cleared, *ep, timeoutMs);
					} else {
						HoldCall(*ep, args, durationMs + timeoutMs);
					}
				}
				ep->FinishCall();
			}
		}
	}

	// the top level fields describe the last call, "calls" has all of them
	std::vector<CallStats> finished = ep->GetFinished();
	if (finished.empty())
		finished.push_back(ep->GetStats());
	CallStats stats = finished.back();
	if (stats.display.IsEmpty()) {
		PWaitAndSignal lock(connectDisplayMutex);
		stats.display = connectDisplay;
	}
	unsigned connectedCalls = 0;
	for (size_t i = 0; i < finished.size(); ++i)
		if (finished[i].connected)
			++connectedCalls;

	bool unregistered = false;
	if (registered) {
		H323Gatekeeper * gatekeeper = ep->GetGatekeeper();
		unregistered = (gatekeeper != NULL) && gatekeeper->UnregistrationRequest(H225_UnregRequestReason::e_maintenance);
	}

	PTextFile out;
	if (!out.Open(args.GetOptionString("result"), PFile::WriteOnly)) {
		cerr << "Can't write " << args.GetOptionString("result") << endl;
		SetTerminationValue(2);
	} else {
		out << "{\n"
			<< "  \"alias\": " << JSONString(alias) << ",\n"
			<< "  \"registered\": " << (registered ? "true" : "false") << ",\n"
			<< "  \"registrationRejected\": " << (ep->IsRejected() ? "true" : "false") << ",\n"
			<< "  \"callAttempted\": " << (callAttempted ? "true" : "false") << ",\n"
			<< "  \"connected\": " << (stats.connected ? "true" : "false") << ",\n"
			<< "  \"cleared\": " << (stats.cleared ? "true" : "false") << ",\n"
			<< "  \"endReason\": " << JSONString(stats.endReason) << ",\n"
			<< "  \"q931Cause\": " << (stats.cleared ? stats.q931Cause : 0) << ",\n"
			<< "  \"durationMs\": " << stats.durationMs << ",\n"
			<< "  \"h245Tunneling\": " << (stats.h245Tunneling ? "true" : "false") << ",\n"
			<< "  \"fastStart\": " << (stats.fastStart ? "true" : "false") << ",\n"
			<< "  \"mediaTunneled\": " << (stats.mediaTunneled ? "true" : "false") << ",\n"
			<< "  \"calledNumber\": " << JSONString(stats.calledNumber) << ",\n"
			<< "  \"callingNumber\": " << JSONString(stats.callingNumber) << ",\n"
			<< "  \"calledTON\": " << stats.calledTON << ",\n"
			<< "  \"callingTON\": " << stats.callingTON << ",\n"
			<< "  \"display\": " << JSONString(stats.display) << ",\n"
			<< "  \"sourceAliases\": " << JSONString(stats.sourceAliases) << ",\n"
			<< "  \"userInput\": " << JSONString(stats.userInput) << ",\n"
			<< "  \"encryption\": " << JSONString(stats.encryption) << ",\n"
			<< "  \"paused\": " << (stats.paused ? "true" : "false") << ",\n"
			<< "  \"rtpReceivedAtPause\": " << stats.rtpReceivedAtPause << ",\n"
			<< "  \"rtpReceivedAtResume\": " << stats.rtpReceivedAtResume << ",\n"
			<< "  \"rtpSent\": " << stats.rtpSent << ",\n"
			<< "  \"rtpReceived\": " << stats.rtpReceived << ",\n"
			<< "  \"txCodec\": " << JSONString(stats.txCodec) << ",\n"
			<< "  \"rxCodec\": " << JSONString(stats.rxCodec) << ",\n"
			<< "  \"brqConfirmed\": " << (brqResult < 0 ? "null" : (brqResult ? "true" : "false")) << ",\n"
			<< "  \"unregistered\": " << (unregistered ? "true" : "false") << ",\n"
			<< "  \"additiveRRQSent\": " << ((testGk != NULL && testGk->AdditiveRRQSent()) ? "true" : "false") << ",\n"
			<< "  \"callsConnected\": " << connectedCalls << ",\n"
			<< "  \"t120CapReceived\": " << (t120CapReceived ? "true" : "false") << ",\n"
			<< "  \"t120OlcReceived\": " << (t120OlcReceived ? "true" : "false") << ",\n"
			<< "  \"t120OlcRejected\": " << (t120OlcRejected ? "true" : "false") << ",\n"
			<< "  \"t120Connected\": " << (t120Connected ? "true" : "false") << ",\n"
			<< "  \"t120Reply\": " << JSONString(t120Reply) << ",\n"
			<< "  \"calls\": [\n";
		for (size_t i = 0; i < finished.size(); ++i)
			out << "    {\"connected\": " << (finished[i].connected ? "true" : "false")
				<< ", \"calledNumber\": " << JSONString(finished[i].calledNumber)
				<< ", \"callingNumber\": " << JSONString(finished[i].callingNumber)
				<< ", \"endReason\": " << JSONString(finished[i].endReason)
				<< ", \"rtpSent\": " << finished[i].rtpSent << ", \"rtpReceived\": " << finished[i].rtpReceived
				<< "}" << (i + 1 < finished.size() ? "," : "") << "\n";
		out << "  ]\n"
			<< "}\n";
		out.Close();
	}

	ep->RemoveGatekeeper();
	delete ep;
}
