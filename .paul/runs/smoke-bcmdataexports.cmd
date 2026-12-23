@echo off
REM Live smoke for bcmdataexports dispatch + operations (AC-7).
REM Usage: .paul\runs\smoke-bcmdataexports.cmd [port]
setlocal
set PORT=%1
if "%PORT%"=="" set PORT=4597
set BASE=http://127.0.0.1:%PORT%/
set HDR=-H "Content-Type: application/x-amz-json-1.1"
set AUTH=-H "Authorization: AWS4-HMAC-SHA256 Credential=t/20260101/us-east-1/x/aws4_request"

echo waiting for laws on %PORT% ...
:wait
netstat -ano | findstr ":%PORT% " | findstr LISTENING >nul || (
  ping -n 2 127.0.0.1 >nul
  goto wait
)

echo === ListExports (proves dispatch arm) ===
curl -s -w "\nSTATUS=%%{http_code}\n" -X POST %BASE% %HDR% -H "X-Amz-Target: AWSBillingAndCostManagementDataExports.ListExports" %AUTH% -d "{}"

echo === CreateExport ===
curl -s -w "\nSTATUS=%%{http_code}\n" -X POST %BASE% %HDR% -H "X-Amz-Target: AWSBillingAndCostManagementDataExports.CreateExport" %AUTH% -d @.paul\runs\bcm-create.json

echo === GetExport ===
curl -s -w "\nSTATUS=%%{http_code}\n" -X POST %BASE% %HDR% -H "X-Amz-Target: AWSBillingAndCostManagementDataExports.GetExport" %AUTH% -d "{\"ExportArn\":\"arn:aws:bcm-data-exports:us-east-1:000000000000:export/smoke\"}"

echo === ListExecutions ===
curl -s -w "\nSTATUS=%%{http_code}\n" -X POST %BASE% %HDR% -H "X-Amz-Target: AWSBillingAndCostManagementDataExports.ListExecutions" %AUTH% -d "{\"ExportArn\":\"arn:aws:bcm-data-exports:us-east-1:000000000000:export/smoke\"}"

echo === GetExport unknown ARN (must be 400 ResourceNotFoundException) ===
curl -s -w "\nSTATUS=%%{http_code}\n" -X POST %BASE% %HDR% -H "X-Amz-Target: AWSBillingAndCostManagementDataExports.GetExport" %AUTH% -d "{\"ExportArn\":\"arn:aws:bcm-data-exports:us-east-1:0:export/nope\"}"

echo === CreateExport malformed (must be 400 ValidationException) ===
curl -s -w "\nSTATUS=%%{http_code}\n" -X POST %BASE% %HDR% -H "X-Amz-Target: AWSBillingAndCostManagementDataExports.CreateExport" %AUTH% -d "{\"Export\":{\"Name\":\"bad\"}}"

echo === DeleteExport ===
curl -s -w "\nSTATUS=%%{http_code}\n" -X POST %BASE% %HDR% -H "X-Amz-Target: AWSBillingAndCostManagementDataExports.DeleteExport" %AUTH% -d "{\"ExportArn\":\"arn:aws:bcm-data-exports:us-east-1:000000000000:export/smoke\"}"

endlocal
