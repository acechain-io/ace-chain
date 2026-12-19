Imports System
Imports System.IO
Imports System.Threading.Tasks

Module Program
    Sub Main(args As String())
        RunAsync().GetAwaiter().GetResult()
    End Sub

    Private Async Function RunAsync() As Task
        Try
            Dim rpcUrl = Required("RPC_URL")
            Dim chainId = UInteger.Parse(Required("CHAIN_ID"))
            Dim recipientPath = Required("RECIPIENT_JSON_FILE")
            Dim mnemonic = If(Environment.GetEnvironmentVariable("ACEGF_MNEMONIC"), "").Trim()
            Dim passphrase = If(Environment.GetEnvironmentVariable("ACEGF_PASSPHRASE"), "")
            If mnemonic = "" OrElse passphrase = "" Then
                Dim fromFile = LoadEnvFileValue("ACEGF_MNEMONIC")
                If mnemonic = "" Then mnemonic = fromFile
                Dim filePassphrase = LoadEnvFileValue("ACEGF_PASSPHRASE")
                If passphrase = "" Then passphrase = filePassphrase
            End If
            If mnemonic = "" Then Throw New InvalidOperationException("set ACEGF_MNEMONIC or ACEGF_ENV_FILE")
            Dim recipient = RecipientKeys.LoadFromFile(recipientPath)

            Dim now = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            Dim runId = "VB-" & DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
            Dim invoice As New InvoiceInput With {
                .DocNumber = EnvOr("INVOICE_DOC_NUMBER", "INV-" & runId),
                .LegalId = EnvOr("INVOICE_LEGAL_ID", "VAT-" & runId),
                .Currency = EnvOr("INVOICE_CURRENCY", "EUR"),
                .FaceAmount = EnvOr("INVOICE_FACE_AMOUNT", "100000"),
                .FinancingBase = EnvOr("INVOICE_FINANCING_BASE", "80000"),
                .IssuedAt = now,
                .DueAt = now + 30L * 86400L,
                .SellerName = EnvOr("SELLER_NAME", "Demo Seller"),
                .BuyerName = EnvOr("BUYER_NAME", "Demo Buyer"),
                .Description = "Invoice minted from the local VB.NET integration sample"
            }

            Dim minter = Await AceLocalInvoiceMinter.OpenAsync(rpcUrl, chainId, mnemonic, passphrase)
            Dim result = Await minter.MintInvoiceAsync(invoice, recipient)
            Console.WriteLine("issuer id_com:  " & result.IssuerIdCom)
            Console.WriteLine("recipient:      " & result.RecipientIdCom)
            Console.WriteLine("collection id:  " & result.CollectionId)
            Console.WriteLine("token id:       " & result.TokenId)
            Console.WriteLine("mint tx:        " & result.MintTx & " (block " & result.BlockSlot.ToString() & ")")
            Console.WriteLine("commitment:     " & result.ContentCommitment)
            Console.WriteLine("uri:            " & result.Uri)
            Console.WriteLine("envelope bytes: " & result.EnvelopeBytes.ToString())
        Catch ex As Exception
            Console.Error.WriteLine(ex.Message)
            Environment.ExitCode = 1
        End Try
    End Function

    Private Shared Function LoadEnvFileValue(name As String) As String
        Dim fromEnv = Environment.GetEnvironmentVariable(name)
        If fromEnv IsNot Nothing AndAlso fromEnv <> "" Then Return fromEnv.Trim()
        Dim file = Environment.GetEnvironmentVariable("ACEGF_ENV_FILE")
        If String.IsNullOrWhiteSpace(file) OrElse Not File.Exists(file) Then Return ""
        For Each line In File.ReadAllLines(file)
            Dim trimmed = line.Trim()
            If trimmed = "" OrElse trimmed.StartsWith("#", StringComparison.Ordinal) OrElse Not trimmed.Contains("="c) Then Continue For
            Dim index = trimmed.IndexOf("="c)
            Dim key = trimmed.Substring(0, index).Trim()
            If key <> name Then Continue For
            Dim value = trimmed.Substring(index + 1).Trim()
            If value.Length >= 2 Then
                If (value.StartsWith("""", StringComparison.Ordinal) AndAlso value.EndsWith("""", StringComparison.Ordinal)) OrElse
                   (value.StartsWith("'", StringComparison.Ordinal) AndAlso value.EndsWith("'", StringComparison.Ordinal)) Then
                    value = value.Substring(1, value.Length - 2)
                End If
            End If
            Return value
        Next
        Return ""
    End Function

    Private Shared Function EnvOr(name As String, fallback As String) As String
        Dim value = Environment.GetEnvironmentVariable(name)
        If String.IsNullOrWhiteSpace(value) Then Return fallback
        Return value.Trim()
    End Function

    Private Shared Function Required(name As String) As String
        Dim value = Environment.GetEnvironmentVariable(name)
        If String.IsNullOrWhiteSpace(value) Then Throw New InvalidOperationException("set " & name)
        Return value.Trim()
    End Function
End Module
