Imports System
Imports System.Runtime.InteropServices

''' <summary>P/Invoke bindings for the public ACE-GF C ABI (acegf.h).</summary>
Public NotInheritable Class AceGfNative
    Private Const LibName As String = "acegf"

    Private Sub New()
    End Sub

    <DllImport(LibName, CallingConvention:=CallingConvention.Cdecl, ExactSpelling:=True)>
    Private Shared Sub acegf_free_string(ptr As IntPtr)
    End Sub

    <DllImport(LibName, CallingConvention:=CallingConvention.Cdecl, ExactSpelling:=True)>
    Private Shared Function acegf_native_identity_id(
        mnemonic As IntPtr,
        passphrase As IntPtr,
        chainId As UInteger
    ) As IntPtr
    End Function

    <DllImport(LibName, CallingConvention:=CallingConvention.Cdecl, ExactSpelling:=True)>
    Private Shared Function acegf_ml_dsa_44_pubkey_hex(
        mnemonic As IntPtr,
        passphrase As IntPtr
    ) As IntPtr
    End Function

    <DllImport(LibName, CallingConvention:=CallingConvention.Cdecl, ExactSpelling:=True)>
    Private Shared Function acegf_attestation_sign(
        mnemonic As IntPtr,
        passphrase As IntPtr,
        message As Byte(),
        messageLen As UIntPtr
    ) As IntPtr
    End Function

    <DllImport(LibName, CallingConvention:=CallingConvention.Cdecl, ExactSpelling:=True)>
    Private Shared Function acegf_encrypt_for_recipient_pq_v2(
        mnemonic As IntPtr,
        passphrase As IntPtr,
        recipientX25519B64 As IntPtr,
        recipientXkemB64 As IntPtr,
        nonceB64 As IntPtr,
        plaintext As Byte(),
        plaintextLen As UIntPtr
    ) As IntPtr
    End Function

    Private Shared Function AllocUtf8(value As String) As IntPtr
        Return Marshal.StringToCoTaskMemUTF8(value)
    End Function

    Private Shared Function TakeString(ptr As IntPtr) As String
        If ptr = IntPtr.Zero Then Throw New InvalidOperationException("ACE-GF returned a null pointer")
        Try
            Return If(Marshal.PtrToStringUTF8(ptr), "")
        Finally
            acegf_free_string(ptr)
        End Try
    End Function

    Private Shared Function CheckNotError(value As String, operation As String) As String
        If value.StartsWith("error:", StringComparison.Ordinal) Then
            Throw New InvalidOperationException(operation & " failed: " & value.Substring("error:".Length))
        End If
        Return value
    End Function

    Public Shared Function NativeIdentityId(mnemonic As String, passphrase As String, chainId As UInteger) As String
        Dim m = AllocUtf8(mnemonic)
        Dim p = AllocUtf8(passphrase)
        Try
            Dim result = CheckNotError(TakeString(acegf_native_identity_id(m, p, chainId)), "acegf_native_identity_id")
            Return result.ToLowerInvariant()
        Finally
            Marshal.FreeCoTaskMem(m)
            Marshal.FreeCoTaskMem(p)
        End Try
    End Function

    Public Shared Function MlDsa44PubKeyHex(mnemonic As String, passphrase As String) As String
        Dim m = AllocUtf8(mnemonic)
        Dim p = AllocUtf8(passphrase)
        Try
            Dim result = CheckNotError(TakeString(acegf_ml_dsa_44_pubkey_hex(m, p)), "acegf_ml_dsa_44_pubkey_hex")
            Return result.ToLowerInvariant()
        Finally
            Marshal.FreeCoTaskMem(m)
            Marshal.FreeCoTaskMem(p)
        End Try
    End Function

    ''' <summary>Signs the 89-byte attestation preimage and returns the raw ML-DSA-44 signature bytes.</summary>
    Public Shared Function AttestationSign(mnemonic As String, passphrase As String, message As Byte()) As Byte()
        Dim m = AllocUtf8(mnemonic)
        Dim p = AllocUtf8(passphrase)
        Try
            Dim b64 = CheckNotError(
                TakeString(acegf_attestation_sign(m, p, message, New UIntPtr(CULng(message.Length)))),
                "acegf_attestation_sign"
            )
            Return Convert.FromBase64String(b64)
        Finally
            Marshal.FreeCoTaskMem(m)
            Marshal.FreeCoTaskMem(p)
        End Try
    End Function

    ''' <summary>Encrypts to the recipient keys using hybrid v2; returns compact envelope JSON.</summary>
    Public Shared Function EncryptForRecipientV2(
        mnemonic As String,
        passphrase As String,
        recipientX25519B64 As String,
        recipientXkemB64 As String,
        plaintext As Byte()
    ) As String
        Dim m = AllocUtf8(mnemonic)
        Dim p = AllocUtf8(passphrase)
        Dim x = AllocUtf8(recipientX25519B64)
        Dim k = AllocUtf8(recipientXkemB64)
        Dim nonce = AllocUtf8("")
        Try
            Return CheckNotError(
                TakeString(
                    acegf_encrypt_for_recipient_pq_v2(
                        m, p, x, k, nonce, plaintext, New UIntPtr(CULng(plaintext.Length))
                    )
                ),
                "acegf_encrypt_for_recipient_pq_v2"
            )
        Finally
            Marshal.FreeCoTaskMem(m)
            Marshal.FreeCoTaskMem(p)
            Marshal.FreeCoTaskMem(x)
            Marshal.FreeCoTaskMem(k)
            Marshal.FreeCoTaskMem(nonce)
        End Try
    End Function
End Class
