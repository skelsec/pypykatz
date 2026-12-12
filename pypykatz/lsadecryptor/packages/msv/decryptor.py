#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#
import io
import json
import base64
import struct
from pypykatz.commons.common import WindowsBuild, WindowsMinBuild, KatzSystemArchitecture, GenericReader, UniversalEncoder, hexdump
from pypykatz.commons.filetime import filetime_to_dt
from pypykatz.commons.win_datatypes import PVOID
from pypykatz.lsadecryptor.packages.msv.templates import MSV1_0_PRIMARY_CREDENTIAL_STRANGE_DEC
from pypykatz.lsadecryptor.packages.credman.templates import KIWI_CREDMAN_LIST_STARTER, KIWI_CREDMAN_SET_LIST_ENTRY
from pypykatz.lsadecryptor.package_commons import PackageDecryptor

class MsvCredential:
	def __init__(self):
		self.credtype = 'msv'
		self.username = None
		self.domainname = None
		self.NThash = None
		self.LMHash = None
		self.SHAHash = None
		self.DPAPI = None
		self.isoProt = None
		
		
	def to_dict(self):
		t = {}
		t['username'] = self.username
		t['domainname'] = self.domainname
		t['NThash'] = self.NThash
		t['LMHash'] = self.LMHash
		t['SHAHash'] = self.SHAHash
		t['DPAPI'] = self.DPAPI
		return t
		
	def to_json(self):
		return json.dumps(self.to_dict(), cls=UniversalEncoder)
		
	def __str__(self):
		t = '\t== MSV ==\n'
		t += '\t\tUsername: %s\n' % (self.username if self.username else 'NA')
		t += '\t\tDomain: %s\n' % (self.domainname if self.domainname else 'NA')
		if self.isoProt:
			t += '\t\t\t[LSA Isolated Data]\n'
			t += '\t\t\tIs NT Present: %s\n' % (bool(self.isNtOwfPassword))
			t += '\t\t\tContext Handle: %s\n' % (hex(self.contextHandle) if self.contextHandle else 'NA')
			t += '\t\t\tProxy Info: %s\n' % (hex(self.proxyInfo) if self.proxyInfo else 'NA')
			t += '\t\t\tEncrypted blob: %s\n' % (self.encryptedBlob.hex() if self.encryptedBlob else 'NA')
		else:
			t += '\t\tLM: %s\n' % (self.LMHash.hex() if self.LMHash else 'NA')
			t += '\t\tNT: %s\n' % (self.NThash.hex() if self.NThash else 'NA')
			t += '\t\tSHA1: %s\n' % (self.SHAHash.hex() if self.SHAHash else 'NA')
		t += '\t\tDPAPI: %s\n' % (self.DPAPI.hex() if self.DPAPI else 'NA')
		return t
		
class CredmanCredential:
	def __init__(self):
		self.credtype = 'credman'
		self.luid = None
		self.username = None
		self.password = None
		self.password_raw = b''
		self.domainname = None

	def to_dict(self):
		t = {}
		t['credtype'] = self.credtype
		t['username'] = self.username
		t['domainname'] = self.domainname
		t['password'] = self.password
		t['password_raw'] = self.password_raw
		t['luid'] = self.luid
		return t
		
	def to_json(self):
		return json.dumps(self.to_dict())
		
	def __str__(self):
		t = '\t== CREDMAN [%x]==\n' % self.luid
		t += '\t\tluid %s\n' % self.luid
		t += '\t\tusername %s\n' % self.username
		t += '\t\tdomain %s\n' % self.domainname
		t += '\t\tpassword %s\n' % self.password
		t += '\t\tpassword (hex)%s\n' % self.password_raw.hex()
		return t
		
		
class LogonSession:
	grep_header = ['packagename', 'domain', 'user', 'NT', 'LM', 'SHA1', 'masterkey', 'sha1_masterkey', 'key_guid','plaintext']
	
	def __init__(self):
		self.authentication_id = None
		self.session_id = None
		self.username = None
		self.domainname = None
		self.logon_server = None
		self.logon_time = None
		self.sid = None
		self.luid = None
		
		self.msv_creds = []
		self.wdigest_creds = []
		self.ssp_creds = []
		self.livessp_creds = []
		self.dpapi_creds = []
		self.kerberos_creds = []
		self.credman_creds = []
		self.tspkg_creds = []
		self.cloudap_creds = []
	
	@staticmethod
	def parse(entry, reader):
		"""
		Converts KIWI_MSV1_0_LIST type objects into a unified class
		"""
		lsc = LogonSession()
		lsc.authentication_id = entry.LocallyUniqueIdentifier
		lsc.session_id = entry.Session
		lsc.username = entry.UserName.read_string(reader)
		lsc.domainname = entry.Domaine.read_string(reader)
		
		lsc.logon_server = entry.LogonServer.read_string(reader)
		if entry.LogonTime != 0:
			lsc.logon_time = filetime_to_dt(entry.LogonTime).isoformat()
		lsc.sid = str(entry.pSid.read(reader))
		lsc.luid = entry.LocallyUniqueIdentifier
		return lsc
		
	def to_dict(self):
		t = {}
		t['authentication_id'] = self.authentication_id
		t['session_id'] = self.session_id
		t['username'] = self.username
		t['domainname'] = self.domainname
		t['logon_server'] = self.logon_server
		t['logon_time'] = self.logon_time
		t['sid'] = self.sid
		t['luid'] = self.luid
		t['msv_creds']  = []
		t['wdigest_creds']  = []
		t['ssp_creds']  = []
		t['livessp_creds']  = []
		t['dpapi_creds']  = []
		t['kerberos_creds']  = []
		t['credman_creds']  = []
		t['tspkg_creds']  = []
		t['cloudap_creds'] = []
		for cred in self.msv_creds:
			t['msv_creds'].append(cred.to_dict())
		for cred in self.wdigest_creds:
			t['wdigest_creds'].append(cred.to_dict())
		for cred in self.ssp_creds:
			t['ssp_creds'].append(cred.to_dict())
		for cred in self.livessp_creds:
			t['livessp_creds'].append(cred.to_dict())
		for cred in self.dpapi_creds:
			t['dpapi_creds'].append(cred.to_dict())
		for cred in self.kerberos_creds:
			t['kerberos_creds'].append(cred.to_dict())
		for cred in self.credman_creds:
			t['credman_creds'].append(cred.to_dict())
		for cred in self.tspkg_creds:
			t['tspkg_creds'].append(cred.to_dict())
		for cred in self.cloudap_creds:
			t['cloudap_creds'].append(cred.to_dict())
		return t
		
	def to_json(self):
		return json.dumps(self.to_dict(), cls=UniversalEncoder)
	
	def __str__(self):
		t = '== LogonSession ==\n'
		t += 'authentication_id %s (%x)\n' % (self.authentication_id, self.authentication_id)
		t += 'session_id %s\n' % self.session_id
		t += 'username %s\n' % self.username
		t += 'domainname %s\n' % self.domainname
		t += 'logon_server %s\n' % self.logon_server
		t += 'logon_time %s\n' % self.logon_time
		t += 'sid %s\n' % self.sid
		t += 'luid %s\n' % self.luid
		if len(self.msv_creds) > 0:
			for cred in self.msv_creds:
				t+= '%s' % str(cred)
		if len(self.wdigest_creds) > 0:
			for cred in self.wdigest_creds:
				t+= str(cred)
		if len(self.ssp_creds) > 0:
			for cred in self.ssp_creds:
				t+= str(cred)
		if len(self.livessp_creds) > 0:
			for cred in self.livessp_creds:
				t+= str(cred)
		if len(self.kerberos_creds) > 0:
			for cred in self.kerberos_creds:
				t+= str(cred)
		if len(self.wdigest_creds) > 0:
			for cred in self.wdigest_creds:
				t+= str(cred)
		if len(self.credman_creds) > 0:
			for cred in self.credman_creds:
				t+= str(cred)
		if len(self.tspkg_creds) > 0:
			for cred in self.tspkg_creds:
				t+= str(cred)
		if len(self.dpapi_creds) > 0:
			for cred in self.dpapi_creds:
				t+= str(cred)
		if len(self.cloudap_creds) > 0:
			for cred in self.cloudap_creds:
				t+= str(cred)
		return t

	def to_row(self):
		for cred in self.msv_creds:
			t = cred.to_dict()
			yield [self.luid, 'msv', self.session_id, self.sid, 'msv', '', self.domainname, self.username, 'NT', t['NThash'].hex() if t['NThash'] else '']
			yield [self.luid, 'msv', self.session_id, self.sid, 'msv', '', self.domainname, self.username, 'LM', t['LMHash'].hex() if t['LMHash'] else '']
			yield [self.luid, 'msv', self.session_id, self.sid, 'msv', '', self.domainname, self.username, 'sha1', t['SHAHash'].hex() if t['SHAHash'] else '']
		for cred in self.wdigest_creds:
			t = cred.to_dict()
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'plaintext', t['password']]
		for cred in self.ssp_creds:
			t = cred.to_dict()
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'plaintext', t['password']]
		for cred in self.livessp_creds:
			t = cred.to_dict()
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'plaintext', t['password']]
		for cred in self.dpapi_creds:
			t = cred.to_dict()
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'masterkey', t['masterkey']]
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'sha1', t['sha1_masterkey']]
		for cred in self.kerberos_creds:
			t = cred.to_dict()
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'plaintext', t['password']]
		for cred in self.credman_creds:
			t = cred.to_dict()
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'plaintext', t['password']]
		for cred in self.tspkg_creds:
			t = cred.to_dict()
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'plaintext', t['password']]
		for cred in self.cloudap_creds:
			t = cred.to_dict()
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'masterkey', str(cred.get_masterkey_hex())]
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'sha1', str(t['dpapi_key_sha1'])]
			yield [self.luid, t['credtype'], self.session_id, self.sid, t['credtype'], '', self.domainname, self.username, 'PRT', str(t['PRT'])]

	def to_grep_rows(self):
		for cred in self.msv_creds:
			t = cred.to_dict()
			yield [
				'msv', 
				self.domainname, 
				self.username, 
				t['NThash'].hex() if t['NThash'] else '', 
				t['LMHash'].hex() if t['LMHash'] else '', 
				t['SHAHash'].hex() if t['SHAHash'] else '',
				'',
				'',
				'',
				''
			]
		
		for package in [self.wdigest_creds, self.ssp_creds, self.livessp_creds, self.credman_creds, self.tspkg_creds]:
			for cred in package:
				t = cred.to_dict()
				if t['password'] is not None:
					yield [str(t['credtype']), str(t['domainname']), str(t['username']), '', '', '', '', '', '', str(t['password'])]

		for cred in self.kerberos_creds:
			t = cred.to_dict()
			if t['password'] is not None or t['pin'] is not None:
				pin = ''
				if t['pin'] is not None:
					pin = '[PIN]%s' % t['pin']
					yield [str(t['credtype']), str(t['domainname']), str(t['username']), '', '', '', '', '', '', pin]
				if t['password'] is not None:
					yield [str(t['credtype']), str(t['domainname']), str(t['username']), '', '', '', '', '', '', str(t['password'])]
		
		for cred in self.dpapi_creds:
			t = cred.to_dict()
			yield [str(t['credtype']), '', '', '', '', '', str(t['masterkey']), str(t['sha1_masterkey']), str(t['key_guid']), '']
		
		for cred in self.cloudap_creds:
			t = cred.to_dict()
			yield [str(t['credtype']), '', '', '', '', '', str(cred.get_masterkey_hex()), str(t['dpapi_key_sha1']), str(t['key_guid']), str(t['PRT'])]



		
		
class MsvDecryptor(PackageDecryptor):
	def __init__(self, reader, decryptor_template, lsa_decryptor, credman_template, sysinfo):
		super().__init__('Msv', lsa_decryptor, sysinfo, reader)
		self.decryptor_template = decryptor_template
		self.credman_decryptor_template = credman_template
		self.entries = []
		self.entries_seen = {}
		self.logon_sessions = {}
		self.logon_session_count = None
		
		self.current_logonsession = None

	def _rd(self, addr, size):
		"""Read `size` bytes at absolute address `addr` via the underlying reader."""
		self.reader.move(addr)
		return self.reader.read(size)

	def _ptr_plausible(self, ptr):
		return ptr is not None and 0x10000 < ptr < 0x7fffffffffff

	def _is_msv_entry(self, addr, entry_size = 0x140):
		"""Heuristic validation that `addr` points to a KIWI_MSV1_0_LIST_6x logon session entry."""
		try:
			d = self._rd(addr, entry_size)
		except Exception:
			return False
		q = lambda o: int.from_bytes(d[o:o+8], 'little', signed = False)
		w = lambda o: int.from_bytes(d[o:o+2], 'little', signed = False)
		# LUID @ 0x70 must be nonzero
		if q(0x70) == 0:
			return False
		# UserName UNICODE_STRING @ 0xa0: Length + plausible buffer
		for uoff in (0xa0, 0xb0):
			ulen = w(uoff)
			if ulen == 0:
				continue
			if ulen > 0x400:
				return False
			buf = q(uoff + 8)
			if not self._ptr_plausible(buf):
				return False
			try:
				s = self._rd(buf, ulen).decode('utf-16-le')
			except Exception:
				return False
			if not all(0x20 <= ord(c) < 0x3000 or c in ' $.' for c in s):
				return False
		return True

	def _find_logonlist_head_scan(self):
		"""
		Fallback for builds where the stock signature offsets resolve a wrong address.
		Scans lsasrv .data for bidirectionally-consistent LIST_ENTRY heads and returns
		the head whose entries look like MSV logon sessions.
		"""
		base = None
		for mod in self.reader.modules:
			if str(mod.name).lower().endswith('lsasrv.dll'):
				base = mod.baseaddress
				size = mod.size
				break
		if base is None:
			raise Exception('lsasrv.dll module not found for head scan')
		# parse PE header for .data section
		e_lfanew = int.from_bytes(self._rd(base + 0x3c, 4), 'little')
		nsec = int.from_bytes(self._rd(base + e_lfanew + 6, 2), 'little')
		sec0 = base + e_lfanew + 24 + int.from_bytes(self._rd(base + e_lfanew + 20, 2), 'little')
		data_rva = data_size = None
		for i in range(nsec):
			so = sec0 + i * 40
			name = self._rd(so, 8).rstrip(b'\x00')
			vsz = int.from_bytes(self._rd(so + 8, 4), 'little')
			va = int.from_bytes(self._rd(so + 12, 4), 'little')
			ch = int.from_bytes(self._rd(so + 36, 4), 'little')
			if name == b'.data':
				data_rva, data_size = va, max(vsz, 0x1000)
				break
		if data_rva is None:
			raise Exception('.data section not found in lsasrv')
		d0, d1 = base + data_rva, base + data_rva + data_size
		raw = self._rd(d0, d1 - d0)
		best_head, best_count = None, 0
		for off in range(0, len(raw) - 16, 8):
			A = d0 + off
			F, B = int.from_bytes(raw[off:off+8], 'little'), int.from_bytes(raw[off+8:off+16], 'little')
			if not self._ptr_plausible(F) or not self._ptr_plausible(B):
				continue
			try:
				blinkback = int.from_bytes(self._rd(F + 8, 8), 'little')
			except Exception:
				continue
			if blinkback != A:
				continue
			# walk the list, count valid-looking MSV entries
			seen, count, cur = set(), 0, F
			for _ in range(256):
				if cur == A or cur in seen or not self._ptr_plausible(cur):
					break
				seen.add(cur)
				if self._is_msv_entry(cur):
					count += 1
				try:
					cur = int.from_bytes(self._rd(cur, 8), 'little')
				except Exception:
					break
			if count > best_count:
				best_head, best_count = A, count
		if best_head is None or best_count == 0:
			raise Exception('No MSV-like LIST_ENTRY head found in lsasrv .data')
		self.log('Head scan found LogonSessionList @ %s with %d entries' % (hex(best_head), best_count))
		return best_head

	def find_first_entry(self):
		#finding signature
		position = self.find_signature('lsasrv.dll',self.decryptor_template.signature)
		self.log('Signature position @ %s' % hex(position))

		self.logon_session_count = 1
		#getting logon session ptr (stock logic, wrapped for validation)
		ptr_entry = None
		ptr_entry_loc = None
		try:
			#getting logon session count (stock behavior, only trusted if the head validates)
			if self.sysinfo.architecture == KatzSystemArchitecture.X64:
				if self.sysinfo.buildnumber >= WindowsBuild.WIN_8.value or (WindowsMinBuild.WIN_8.value <= self.sysinfo.buildnumber < WindowsMinBuild.WIN_BLUE.value and self.sysinfo.msv_dll_timestamp > 0x60000000):
					self.log('Logon session count PTR @ %s' % hex(position + self.decryptor_template.offset2))
					count_ptr_loc = self.reader.get_ptr_with_offset(position + self.decryptor_template.offset2)
					self.log('Logon session count PTR -> %s' % hex(count_ptr_loc))
					self.reader.move(count_ptr_loc)
					self.logon_session_count = int.from_bytes(self.reader.read(1), byteorder = 'big', signed = False)
					self.log('Logon session count: %s' % self.logon_session_count)

			self.log('Logon session PTR @ %s' % hex(position + self.decryptor_template.first_entry_offset))
			additional_offset = 0
			if self.decryptor_template.first_entry_offset_correction != 0:
				self.log('This template uses offset correction!')
				offsetpos = position + self.decryptor_template.first_entry_offset_correction
				self.log('Fetching additional offset from %s' % hex(offsetpos))
				additional_offset = int.from_bytes(self._rd(offsetpos, 4), byteorder = 'little', signed = False)
				self.log('Additional offset value: %s' % hex(additional_offset))
				
			ptr_entry_loc = self.reader.get_ptr_with_offset(position + self.decryptor_template.first_entry_offset) + additional_offset		
			self.log('Logon session PTR -> %s' % hex(ptr_entry_loc))
			ptr_entry = self.reader.get_ptr(ptr_entry_loc) 
			self.log('Logon session @ %s' % hex(ptr_entry))
		except Exception as e:
			self.log('Stock resolution failed: %s' % e)

		# validate the resolved list head: entry's Blink must point back at the head
		# (on Win11 24H2+ the stock correction resolves a wrong address)
		valid = False
		if ptr_entry is not None and self._ptr_plausible(ptr_entry_loc):
			try:
				back = int.from_bytes(self._rd(ptr_entry + 8, 8), 'little')
				valid = (back == ptr_entry_loc)
			except Exception:
				valid = False
			if valid and not self._is_msv_entry(ptr_entry):
				valid = False
		if not valid:
			self.log('Stock head invalid for this build -- falling back to .data head scan')
			ptr_entry_loc = self._find_logonlist_head_scan()
			self.logon_session_count = 1  # scanned head is a single circular list; walk covers all entries
			ptr_entry = int.from_bytes(self._rd(ptr_entry_loc, 8), 'little')
			self.log('Scanned head -> %s' % hex(ptr_entry))
		return ptr_entry, ptr_entry_loc

	
	def add_entry(self, entry):
		self.current_logonsession = LogonSession.parse(entry, self.reader)

		# On Win11 24H2+ this field holds flags (eg. 0x20007d0), not a pointer.
		# Treating any nonzero value as a pointer makes parse_credman_credentials
		# throw on garbage, the exception is swallowed upstream and the session is dropped.
		if entry.CredentialManager.value > 0x10000000000:
			self.parse_credman_credentials(entry)
		
		if entry.Credentials_list_ptr.value != 0:
			self.log_ptr(entry.Credentials_list_ptr.value, 'KIWI_MSV1_0_CREDENTIALS_LIST')
			self.walk_list(entry.Credentials_list_ptr, self.add_credentials)
		else:
			self.log('No credentials in this structure!')
		
		self.logon_sessions[self.current_logonsession.luid] = self.current_logonsession
		
	def add_credentials(self, primary_credentials_list_entry):
		#print('PrimaryCredentials_ptr %s' % primary_credentials_list_entry.PrimaryCredentials_ptr.value)
		self.reader.move(primary_credentials_list_entry.PrimaryCredentials_ptr.value)
		#print('PrimaryCredentials_ptr %s' % primary_credentials_list_entry.PrimaryCredentials_ptr)
		self.walk_list(
			primary_credentials_list_entry.PrimaryCredentials_ptr, 
			self.add_primary_credentials
		)
		
	def parse_credman_credentials(self, logon_session):
		self.log_ptr(logon_session.CredentialManager.value, 'KIWI_CREDMAN_SET_LIST_ENTRY')
		credman_set_list_entry = logon_session.CredentialManager.read(self.reader, override_finaltype = KIWI_CREDMAN_SET_LIST_ENTRY)
		self.log_ptr(credman_set_list_entry.list1.value, 'KIWI_CREDMAN_LIST_STARTER')
		list_starter = credman_set_list_entry.list1.read(self.reader, override_finaltype = KIWI_CREDMAN_LIST_STARTER)
		self.log_ptr(list_starter.start.value, 'KIWI_CREDMAN_LIST_ENTRY')
		if list_starter.start.value != list_starter.start.location:
			self.walk_list(list_starter.start, self.add_credman_credential, override_ptr = self.credman_decryptor_template.list_entry)
		
	def add_credman_credential(self, credman_credential_entry):
		c = CredmanCredential()
		c.username = credman_credential_entry.user.read_string(self.reader)
		c.domainname = credman_credential_entry.server2.read_string(self.reader)
		
		if credman_credential_entry.cbEncPassword and credman_credential_entry.cbEncPassword != 0:
			enc_data = credman_credential_entry.encPassword.read_raw(self.reader, credman_credential_entry.cbEncPassword)
			if c.username.endswith('$') is True:
				c.password, c.password_raw = self.decrypt_password(enc_data, bytes_expected=True)
				if c.password is not None:
					c.password = c.password.hex()
			else:
				c.password, c.password_raw = self.decrypt_password(enc_data)
		
		c.luid = self.current_logonsession.luid
			
		self.current_logonsession.credman_creds.append(c)
		
	def get_proxy_info(self, msv1_0_module):
		old_pos = self.reader.tell()

		msv1_0_module = self.reader.reader.get_module_by_name("msv1_0.dll")
		if msv1_0_module is None:
			self.reader.move(old_pos)
			return 0

		try:
			position = self.find_signature('msv1_0.dll', b'\xe0zRE}*\xecL\xb2\x14s\x9fAY\xc3\x92')
			position = self.find_signature('msv1_0.dll', struct.pack('<Q', position - 4))
			position = self.find_signature('msv1_0.dll', struct.pack('<Q', position))
		except:
			position = 0

		msv1_0_module.proxyInfo = position

		self.reader.move(old_pos)

		return position
	
	def add_primary_credentials(self, primary_credentials_entry):
		encrypted_credential_data = primary_credentials_entry.encrypted_credentials.read_data(self.reader)

		#this is super-strange but sometimes the encrypted data can be empty (seen in forensics images)
		if not encrypted_credential_data:
			return
		
		self.log('Encrypted credential data \n%s' % hexdump(encrypted_credential_data))
		self.log('Decrypting credential structure')
		dec_data, raw_dec = self.decrypt_password(encrypted_credential_data, bytes_expected = True)
		self.log('%s: \n%s' % (self.decryptor_template.decrypted_credential_struct.__name__, hexdump(dec_data)))

		struct_reader = GenericReader(dec_data, self.sysinfo.architecture)
		if len(dec_data) == MSV1_0_PRIMARY_CREDENTIAL_STRANGE_DEC.size and dec_data[4:8] == b'\xcc\xcc\xcc\xcc':
			creds_struct = MSV1_0_PRIMARY_CREDENTIAL_STRANGE_DEC(struct_reader)
		else:
			creds_struct = self.decryptor_template.decrypted_credential_struct(struct_reader)
		
		
		cred = MsvCredential()
		
		if creds_struct.UserName:
			try:
				cred.username = creds_struct.UserName.read_string(struct_reader)
			except Exception as e:
				self.log('Failed to get username, reason : %s' % str(e))
		if creds_struct.LogonDomainName:
			try:
				cred.domainname = creds_struct.LogonDomainName.read_string(struct_reader)
			except Exception as e:
				self.log('Failed to get domainname, reason : %s' % str(e))

		
		if hasattr(creds_struct, 'DPAPIProtected') and creds_struct.DPAPIProtected != b'\x00'*16:
			cred.DPAPI = creds_struct.DPAPIProtected
		
		if hasattr(creds_struct, 'isIso'):
			cred.isoProt = bool(creds_struct.isIso[0])
		
		if cred.isoProt is True and hasattr(creds_struct, 'encryptedBlob'):
			if creds_struct.pNtlmCredIsoInProc:
				old_pos = self.reader.tell()
				self.reader.move(creds_struct.pNtlmCredIsoInProc + 0x10)
				cred.contextHandle = PVOID(self.reader).value
				self.reader.move(old_pos)
			
			cred.encryptedBlob = creds_struct.encryptedBlob
			cred.isNtOwfPassword = creds_struct.isNtOwfPassword

			msv1_0_module = self.reader.reader.get_module_by_name("msv1_0.dll")
			if hasattr(msv1_0_module, 'proxyInfo'):
				cred.proxyInfo = msv1_0_module.proxyInfo
			else:
				cred.proxyInfo = self.get_proxy_info(msv1_0_module)
		else:
			cred.NThash = creds_struct.NtOwfPassword
				
			if creds_struct.LmOwfPassword and creds_struct.LmOwfPassword != b'\x00'*16:
				cred.LMHash = creds_struct.LmOwfPassword
			cred.SHAHash = creds_struct.ShaOwPassword
		
		self.current_logonsession.msv_creds.append(cred)
	
	def start(self):
		entry_ptr_value, entry_ptr_loc = self.find_first_entry()
		for i in range(self.logon_session_count):
			self.reader.move(entry_ptr_loc)
			for x in range(i*2): #skipping offset in an architecture-agnostic way
				self.reader.read_int() #does nothing just moves the position
				#self.log('moving to other logon session')

			self.log_ptr(entry_ptr_loc, 'PKIWI_MSV1_0_LIST')
			entry_ptr = self.decryptor_template.list_entry(self.reader)
			
			if entry_ptr.location == entry_ptr.value:
				# when there are multiple logon sessions (modern windows) there are cases when the
				# logon session list doesnt exist anymore. worry not, there are multiple of them, 
				# but we need to skip the ones that are empty (eg. pointer points to itself)
				continue
			
			self.walk_list(entry_ptr, self.add_entry)

		#self.brute_test()
	
	#def brute_test(self):
	#	from pypykatz.commons.win_datatypes import LUID
	#	luid_int = 1138792
	#	luid_bytes = luid_int.to_bytes(8, byteorder='little', signed=False)
	#	needle_luid = LUID(io.BytesIO(luid_bytes)).value
	#	offset = 0x70
	#
	#	for luid_pos in self.reader.find_all_global(luid_bytes):
	#		self.reader.move(luid_pos - offset)
	#		et = self.decryptor_template.list_entry(self.reader).finaltype
	#		self.reader.move(luid_pos - offset)
	#		test_ptr = et(self.reader)
	#		if test_ptr.LocallyUniqueIdentifier == needle_luid:
	#			print('HIT!')
	#			entry_ptr = self.decryptor_template.list_entry(self.reader)
	#			try:
	#				self.walk_list(test_ptr.Flink, self.add_entry)
	#			except Exception as e:
	#				print('ERR! %s' % e)