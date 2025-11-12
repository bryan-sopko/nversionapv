const axios = require('axios');
const apiHandler = require('./apiService/apiHandler.js');

jest.mock('axios');

describe('apiHandler', () => {
    beforeEach(() => {
        jest.clearAllMocks();
    });

    test('apvReport should fetch and return the APV report data', async () => {
        const mockReportId = '12345';
        const mockReportData = { report: [{ platform: 'npm', name: 'package-name' }] };
        axios.request
            .mockResolvedValueOnce({ data: { report_id: mockReportId } }) // First request for report generation
            .mockResolvedValueOnce({ data: { status: 'completed' } }) // Status check
            .mockResolvedValueOnce({ data: mockReportData }); // Fetch JSON

        const result = await apiHandler.apvReport();

        expect(result).toEqual(mockReportData.report);
        expect(axios.request).toHaveBeenCalledTimes(3);
    });

    test('bulkPackageLookup should return package lookup data', async () => {
        const mockPackages = [{ platform: 'npm', name: 'package-name' }];
        const mockResponse = { packages: mockPackages };
        axios.request.mockResolvedValueOnce({ data: mockResponse });

        const result = await apiHandler.bulkPackageLookup(mockPackages);

        expect(result).toEqual(mockPackages);
        expect(axios.request).toHaveBeenCalledWith(expect.objectContaining({
            method: 'POST',
            url: expect.stringContaining('/packages/lookup'),
            data: { packages: mockPackages }
        }));
    });

    test('bulkReleaseLookup should return release lookup data', async () => {
        const mockReleases = [{ version: '1.0.0' }];
        const mockResponse = { releases: mockReleases };
        axios.request.mockResolvedValueOnce({ data: mockResponse });

        const result = await apiHandler.bulkReleaseLookup(mockReleases);

        expect(result).toEqual(mockReleases);
        expect(axios.request).toHaveBeenCalledWith(expect.objectContaining({
            method: 'POST',
            url: expect.stringContaining('/releases/lookup'),
            data: { releases: mockReleases }
        }));
    });

    test('logAxiosError should log error details', () => {
        const mockError = {
            response: { data: 'Error data', status: 400 },
            request: {},
            message: 'Error message'
        };

        console.error = jest.fn();
        apiHandler.logAxiosError(mockError);

        expect(console.error).toHaveBeenCalledWith('Error message:', mockError.message);
    });
});