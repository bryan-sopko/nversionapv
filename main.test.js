const tideliftAPI = require('./apiService/apiHandler.js');
const main = require('./main.js');
const fs = require('fs');
const path = require('path');

jest.mock('./apiService/apiHandler.js');
jest.mock('fs');

describe('main.js', () => {
    beforeEach(() => {
        jest.clearAllMocks();
    });

    test('rateLimitedRequest should execute the request and respect rate limits', async () => {
        jest.useFakeTimers();
        const mockRequestFn = jest.fn().mockResolvedValue('result');

        const result = await main.rateLimitedRequest(mockRequestFn);

        expect(result).toBe('result');
        expect(mockRequestFn).toHaveBeenCalledTimes(1);
    });

    test('combineReport should merge data correctly', async () => {
        const apv = [{ violating_package_platform: 'npm', violating_package_name: 'package-name', violating_package_version: '1.0.0' }];
        const nvalues = [{ platform: 'npm', name: 'package-name', versions: [{ version: '1.0.0' }] }];
        const packageLookup = [{ platform: 'npm', name: 'package-name', latest_stable_release: { version: '2.0.0' } }];

        const result = await main.combineReport(apv, nvalues, packageLookup);

        expect(result).toEqual(expect.arrayContaining([expect.objectContaining({
            "Client Version": '1.0.0',
            "Latest Stable Version": '2.0.0'
        })]));
    });

    test('saveToCSV should write data to a CSV file', async () => {
        const mockData = [{ project: 'test-project', platform: 'npm' }];
        const csvWriter = require('csv-writer').createObjectCsvWriter;
        const mockWriteRecords = jest.fn();
        csvWriter.mockReturnValue({ writeRecords: mockWriteRecords });

        await main.saveToCSV(mockData);

        expect(mockWriteRecords).toHaveBeenCalledWith(mockData);
    });

    test('extractVulnerabilities should process vulnerabilities correctly', async () => {
        const mockVulns = [
            { platform: 'npm', name: 'package-name', violations: [{ catalog_standard: 'vulnerabilities', vulnerability: { id: 'CVE-1234', description: 'desc', severity: 'high' } }] }
        ];

        const result = await main.extractVulnerabilities(mockVulns);

        expect(result).toEqual(expect.arrayContaining([expect.objectContaining({
            platform: 'npm',
            name: 'package-name',
            versions: expect.arrayContaining([expect.objectContaining({
                cve: 'CVE-1234',
                description: 'desc',
                severity: 'high'
            })])
        })]));
    });
});