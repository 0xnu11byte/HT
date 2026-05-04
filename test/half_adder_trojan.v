module trojan_half_adder (
    input wire A,
    input wire B,
    input wire trigger,
    output wire SUM,
    output wire CARRY
);

wire sum_normal = A ^ B;
wire carry_normal = A & B;

// Trojan: corrupt sum when triggered
assign SUM = trigger ? ~sum_normal : sum_normal;
assign CARRY = carry_normal;

endmodule